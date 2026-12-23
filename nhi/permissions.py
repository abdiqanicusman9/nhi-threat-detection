"""What can an identity really do?

For AWS this reads the policy documents, including Deny, NotAction and roles it can switch into. For Entra it uses
the names of app permissions and directory roles. It answers four questions: how powerful is the identity, can it make
itself an administrator, what sensitive data can it reach, and which of its permissions has it never used?
"""
from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import lru_cache

from .ingest import as_list
from .model import Event, Identity

# Ways to turn limited IAM rights into full ones. Every action in the tuple is needed.
ESCALATION = {
    "edit a policy it already has": ("iam:CreatePolicyVersion",),
    "attach any policy to a user": ("iam:AttachUserPolicy",),
    "attach any policy to a role": ("iam:AttachRolePolicy",),
    "write its own inline policy": ("iam:PutUserPolicy",),
    "write a role's inline policy": ("iam:PutRolePolicy",),
    "create access keys for other users": ("iam:CreateAccessKey",),
    "set another user's password": ("iam:UpdateLoginProfile",),
    "change who can use a role": ("iam:UpdateAssumeRolePolicy", "sts:AssumeRole"),
    "start a Lambda function with a stronger role": ("iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"),
    "start a server with a stronger role": ("iam:PassRole", "ec2:RunInstances"),
}
SECRET_READS = ("secretsmanager:GetSecretValue", "ssm:GetParameter", "s3:GetObject", "dynamodb:Scan", "kms:Decrypt")
WRITES = ("s3:PutObject", "s3:DeleteObject", "ec2:RunInstances", "lambda:UpdateFunctionCode", "dynamodb:PutItem",
          "rds:ModifyDBInstance", "iam:CreateUser", "kms:ScheduleKeyDeletion", "secretsmanager:PutSecretValue")

ENTRA_ADMIN = {"Global Administrator", "Privileged Role Administrator", "RoleManagement.ReadWrite.Directory",
               "AppRoleAssignment.ReadWrite.All"}
ENTRA_ESCALATION = {
    "Application.ReadWrite.All": "add a secret to a stronger app and sign in as it",
    "Application Administrator": "add a secret to a stronger app and sign in as it",
    "Cloud Application Administrator": "add a secret to a stronger app and sign in as it",
    "Directory.ReadWrite.All": "change groups that hold admin rights",
    "UserAuthenticationMethod.ReadWrite.All": "reset an administrator's sign-in method",
}
ENTRA_DATA = ("Mail.", "Files.", "Sites.", "Chat.", "ChannelMessage.", "Notes.")
# Graph permission prefix -> the collections it is for, used to spot permissions that were never used.
GRAPH_USE = {"Mail": {"messages", "mailFolders", "sendMail"}, "Files": {"drive", "drives", "children", "content", "items"},
             "Sites": {"sites", "lists", "items", "drive"}, "User": {"users", "manager"}, "Group": {"groups", "members"},
             "Calendars": {"events", "calendar"}, "AuditLog": {"signIns", "directoryAudits"}, "Reports": {"reports"},
             "Application": {"applications", "servicePrincipals"}, "Directory": {"users", "groups", "directoryRoles"}}


def friendly(resource: str) -> str:
    """An ARN or resource path the way a person would say it."""
    if resource.startswith("arn:aws:s3:::"):
        return "S3 " + resource[13:]
    if ":secret:" in resource:
        return "secret " + resource.split(":secret:")[1]
    if ".vault.azure.net/" in resource:
        return "Key Vault " + resource.split("://")[-1].replace(".vault.azure.net", "")
    if "/vaults/" in resource:
        return "Key Vault " + resource.split("/vaults/")[1]
    return resource


@dataclass
class Access:
    level: int = 0                                  # 0 to 100
    label: str = "no permissions found"
    admin: bool = False
    escalation: list[str] = field(default_factory=list)
    sensitive: list[str] = field(default_factory=list)       # sensitive resources it can read
    granted: set[str] = field(default_factory=set)           # services or app permissions
    everything: bool = False                                 # granted "*"
    path: list[str] = field(default_factory=list)            # roles it goes through to get there
    unused: list[str] = field(default_factory=list)
    outsiders: list[str] = field(default_factory=list)       # who else can use this identity


def _match(pattern: str, value: str) -> bool:
    return fnmatchcase(value.lower(), pattern.lower())


@lru_cache(maxsize=100_000)
def overlap(a: str, b: str) -> bool:
    """Could one resource name match both patterns? Only * is a wildcard."""
    if not a or not b:
        return not (a or b).strip("*")
    if a[0] == "*":
        return overlap(a[1:], b) or overlap(a, b[1:])
    if b[0] == "*":
        return overlap(a, b[1:]) or overlap(a[1:], b)
    return a[0] == b[0] and overlap(a[1:], b[1:])


class Policy:
    """All statements of an identity, evaluated the way IAM does for the common cases: explicit Deny wins."""

    def __init__(self, documents: list[dict]):
        statements = [s for d in documents for s in as_list(d.get("document", {}).get("Statement"))]
        self.allow = [s for s in statements if s.get("Effect") == "Allow"]
        self.deny = [s for s in statements if s.get("Effect") == "Deny" and not s.get("Condition")]

    @staticmethod
    def _covers(s: dict, action: str, resource: str) -> bool:
        if "NotAction" in s:
            hit = not any(_match(p, action) for p in as_list(s["NotAction"]))
        else:
            hit = any(_match(p, action) for p in as_list(s.get("Action")))
        if not hit:
            return False
        if "NotResource" in s:
            return not any(_match(p, resource) for p in as_list(s["NotResource"]))
        patterns = as_list(s.get("Resource", "*"))
        # "Can it do this anywhere?" is true for any resource; a named resource has to match.
        return resource == "" or any(_match(p, resource) for p in patterns)

    def allows(self, action: str, resource: str = "") -> bool:
        return any(self._covers(s, action, resource) for s in self.allow) and \
            not any(self._covers(s, action, resource or "*") for s in self.deny)

    def reaches(self, action: str, pattern: str) -> bool:
        """Allowed on at least one resource that fits the pattern."""
        hit = any(self._covers(s, action, "") and any(overlap(r.lower(), pattern.lower()) for r in as_list(s.get("Resource", "*")))
                  for s in self.allow)
        return hit and not any(self._covers(s, action, pattern) for s in self.deny)

    def everywhere(self, action: str) -> bool:
        """Allowed on every resource, not only some."""
        return self.allows(action) and any(
            self._covers(s, action, "") and "*" in as_list(s.get("Resource")) and not s.get("Condition") for s in self.allow)

    @property
    def admin(self) -> bool:
        full = any("*" in as_list(s.get("Resource")) and not s.get("Condition")
                   and {"*", "*:*", "iam:*"} & set(as_list(s.get("Action"))) for s in self.allow)
        return full and self.allows("iam:AttachUserPolicy")

    def services(self) -> tuple[set[str], bool]:
        names, everything = set(), False
        for s in self.allow:
            for a in as_list(s.get("Action")):
                service = a.split(":")[0].lower()
                everything |= service == "*"
                if service != "*":
                    names.add(service)
            everything |= "NotAction" in s
        return names, everything


def _aws(i: Identity, sensitive: list[str]) -> Access:
    p, a = Policy(i.policies), Access()
    a.granted, a.everything = p.services()
    a.admin = p.admin
    if not a.admin:
        a.escalation = [text for text, need in ESCALATION.items() if all(p.everywhere(n) for n in need)]
    probes = {"s3:GetObject": "s3", "secretsmanager:GetSecretValue": "secretsmanager"}
    for name in sensitive:
        if not name.startswith("arn:aws:"):
            continue
        service = name.split(":")[2]
        if any(svc == service and p.reaches(act, name) for act, svc in probes.items()):
            a.sensitive.append(friendly(name))
    wide_write = [w for w in WRITES if p.everywhere(w)]
    if a.admin:
        a.level, a.label = 100, "full administrator"
    elif a.escalation:
        a.level, a.label = 85, "can make itself administrator"
    elif wide_write:
        a.level, a.label = 60, "can change data across the whole account"
    elif any(p.allows(w) for w in WRITES):
        a.level, a.label = 35, "can change some resources"
    elif a.granted or a.everything:
        a.level, a.label = 45 if any(p.everywhere(r) for r in SECRET_READS) else 15, "read access"
        if a.level == 45:
            a.label = "can read data across the whole account"
    return a


def _entra(i: Identity) -> Access:
    a, held = Access(), i.roles + i.scopes
    a.granted = set(held)
    a.admin = bool(ENTRA_ADMIN & set(i.roles))
    a.escalation = sorted({text for name, text in ENTRA_ESCALATION.items() if name in i.roles}) if not a.admin else []
    data = [h for h in held if h.startswith(ENTRA_DATA)]
    a.sensitive = [f"{h} ({'every mailbox or site' if h in i.roles else 'people who agreed'})" for h in data]
    writes = [h for h in i.roles if "ReadWrite" in h or "Send" in h or "FullControl" in h]
    if a.admin:
        a.level, a.label = 100, "full administrator"
    elif a.escalation:
        a.level, a.label = 85, "can make itself administrator"
    elif any(h in i.roles for h in data):
        a.level, a.label = 65 if set(data) & set(writes) else 55, "can open mail or files of the whole company"
    elif writes:
        a.level, a.label = 50, "can change directory data"
    elif data:
        a.level, a.label = 40, "can open mail or files of people who agreed"
    elif held:
        a.level, a.label = 15, "read access"
    return a


def outsiders(i: Identity) -> list[str]:
    """Trust statements that let people outside the organisation use an AWS role."""
    out, own = [], i.id.split(":")[4] if i.id.startswith("arn:") else ""
    for s in i.trust:
        principal, condition = s.get("Principal"), str(s.get("Condition") or "")
        named = [str(x) for v in principal.values() for x in as_list(v)] if isinstance(principal, dict) else [str(principal)]
        for who in named:
            if who == "*" and not condition:
                out.append("anyone with an AWS account")
            elif "token.actions.githubusercontent.com" in who and ":sub" not in condition:
                out.append("any GitHub repository, because the trust policy doesn't check the repository name")
            elif own and who.startswith("arn:aws:iam::") and own not in who and "ExternalId" not in condition:
                out.append(f"AWS account {who.split(':')[4]}, without an external ID")
    return out


def analyse(identities: dict[str, Identity], events: list[Event], sensitive: list[str]) -> dict[str, Access]:
    """`events` should leave out suspicious activity, or permissions only an attacker used would count as needed."""
    direct = {k: _aws(i, sensitive) if i.provider == "aws" else _entra(i) for k, i in identities.items()}
    used: dict[str, set[str]] = {}
    for e in events:
        if e.identity and e.outcome == "success":
            used.setdefault(e.identity, set()).add(e.service)
    for key, i in identities.items():
        a, seen = direct[key], used.get(key, set())
        if i.provider == "aws":
            a.unused = sorted(a.granted - seen)
        else:
            nouns = {s.split(":", 1)[1] for s in seen if s.startswith("graph:")}
            a.unused = sorted(g for g in a.granted if g.split(".")[0] in GRAPH_USE and not GRAPH_USE[g.split(".")[0]] & nouns)
        a.outsiders = outsiders(i)
    return {k: _through_roles(k, identities, direct) for k in identities}


def _can_assume(i: Identity, role: Identity) -> bool:
    for s in role.trust:
        principal = s.get("Principal")
        named = as_list(principal.get("AWS")) if isinstance(principal, dict) else as_list(principal)
        if s.get("Effect") != "Allow" or not named:
            continue
        if i.id in named:
            return True
        account = i.id.split(":")[4]
        if any(n in ("*", account) or n == f"arn:aws:iam::{account}:root" for n in named) \
                and Policy(i.policies).allows("sts:AssumeRole", role.id):
            return True
    return False


def _through_roles(start: str, identities: dict[str, Identity], direct: dict[str, Access]) -> Access:
    """Follow role switching. An identity is as powerful as the strongest role it can end up in."""
    best, todo, seen = direct[start], [(start, [])], {start}
    if identities[start].provider != "aws":
        return best
    roles = [r for r in identities.values() if r.trust]
    sensitive = list(best.sensitive)
    while todo:
        here, path = todo.pop(0)
        for r in roles:
            if r.id in seen or not _can_assume(identities[here], r):
                continue
            seen.add(r.id)
            todo.append((r.id, path + [r.name]))
            sensitive += [s for s in direct[r.id].sensitive if s not in sensitive]
            if direct[r.id].level > best.level:
                own, there = direct[start], direct[r.id]
                best = Access(there.level, f"{there.label}, by switching to role {r.name}", there.admin, there.escalation,
                              [], own.granted, own.everything, path + [r.name], own.unused, own.outsiders)
    best.sensitive = sensitive
    return best


# CloudTrail records these S3 calls under a name that IAM policies don't use.
IAM_NAMES = {"s3:ListBuckets": "s3:ListAllMyBuckets", "s3:ListObjects": "s3:ListBucket", "s3:ListObjectsV2": "s3:ListBucket",
             "s3:HeadObject": "s3:GetObject", "s3:HeadBucket": "s3:ListBucket"}


def smaller_policy(events: list[Event]) -> dict:
    """An AWS policy that allows only what the identity was seen doing."""
    # Calls that name a resource are kept apart from those that don't, because "list all buckets" only works on "*".
    groups: dict[tuple[str, bool], tuple[set[str], set[str]]] = {}
    for e in events:
        if e.provider == "aws" and e.outcome == "success":
            actions, resources = groups.setdefault((e.service, not e.resource.startswith("arn:")), (set(), set()))
            actions.add(IAM_NAMES.get(e.action, e.action))
            if e.resource.startswith("arn:"):
                resources.add(e.resource)
    statements = []
    for actions, resources in (groups[g] for g in sorted(groups)):
        names = sorted({r.split("/")[0] + "/*" if r.startswith("arn:aws:s3:::") and "/" in r else r for r in resources})
        statements.append({"Effect": "Allow", "Action": sorted(actions), "Resource": names or ["*"]})
    return {"Version": "2012-10-17", "Statement": statements}
