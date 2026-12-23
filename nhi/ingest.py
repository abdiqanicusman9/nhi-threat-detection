"""Read exports from AWS and Microsoft Graph into one inventory and one event list.

Nothing depends on file names. Each document is recognised by its fields:

  AWS     get-account-authorization-details, credential report (CSV), CloudTrail
  Entra   /servicePrincipals, /applications, /oauth2PermissionGrants, app role and directory role assignments,
          service principal sign-ins, directory audits, Graph activity logs, Key Vault audit events
"""
from __future__ import annotations

import base64
import csv
import hashlib
import io
import ipaddress
import json
import re
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .model import Credential, Event, Identity

DATA = Path(__file__).parent / "data"
AI_SERVICES = {"bedrock.amazonaws.com", "bedrock-agentcore.amazonaws.com"}
GRAPH_IDS = re.compile(r"^([0-9a-f-]{20,}|[^/]*@[^/]*|[A-Za-z0-9_=-]{40,}|me|v1\.0|beta)$", re.I)
# CloudTrail sometimes names a service differently from IAM policies.
SERVICE_NAMES = {"monitoring": "cloudwatch", "email": "ses", "tagging": "tag"}
READ_VERBS = re.compile(r"^(Get|List|Describe|Head|BatchGet|Query|Scan|Lookup|Search|Select|View|Simulate)")


def parse_ts(value) -> datetime | None:
    if not isinstance(value, str) or value[:4] in {"", "N/A", "no_i", "not_"}:
        return None
    text = re.sub(r"(\.\d{6})\d+", r"\1", value.strip().replace("Z", "+00:00"))
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    return ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)


def digest(*parts) -> str:
    """An id for records that don't have a unique one."""
    return hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:40]


def as_list(value) -> list:
    return value if isinstance(value, list) else [] if value is None else [value]


def client_family(agent: str) -> str:
    """The tool without its version, so an SDK upgrade does not look like a new tool."""
    a = agent.lower()
    if not a:
        return ""
    if a.endswith(".amazonaws.com") or a == "aws internal":
        return "aws service"
    for needle, name in (("aws-cli", "AWS CLI"), ("console", "AWS console"), ("boto3", "Boto3 SDK"),
                         ("terraform", "Terraform"), ("aws-sdk-go", "AWS Go SDK"), ("aws-sdk-java", "AWS Java SDK"),
                         ("aws-sdk-js", "AWS JavaScript SDK"), ("powershell", "PowerShell"), ("azurecli", "Azure CLI"),
                         ("azure-cli", "Azure CLI"), ("msgraph", "Graph SDK"), ("python-requests", "Python script"),
                         ("curl", "curl"), ("mozilla", "Web browser")):
        if needle in a:
            return name
    return re.split(r"[/ ]", agent, maxsplit=1)[0][:40]


class Networks:
    """Labels addresses from a CSV of known ranges. Anything else becomes its /24 (or /48)."""

    def __init__(self, path: Path | str | None = None):
        with open(path or DATA / "networks.csv", encoding="utf-8", newline="") as f:
            rows = [(ipaddress.ip_network(r["cidr"].strip()), r["name"].strip(), r["kind"].strip()) for r in csv.DictReader(f)]
        self.rows = sorted(rows, key=lambda r: -r[0].prefixlen)
        self.cache: dict[str, tuple[str, str]] = {}

    def lookup(self, ip: str) -> tuple[str, str]:
        if ip not in self.cache:
            self.cache[ip] = self._find(ip)
        return self.cache[ip]

    def _find(self, ip: str) -> tuple[str, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return "", ""                                    # a service name, or nothing
        for net, name, kind in self.rows:
            if net.version == addr.version and addr in net:
                return name, kind
        size = 24 if addr.version == 4 else 48
        return str(ipaddress.ip_network(f"{ip}/{size}", strict=False)), "unknown"


class Inventory:
    """Collects raw records first, then resolves them, because files can arrive in any order."""

    def __init__(self, networks: Networks | None = None, known: dict[str, Identity] | None = None, humans: set[str] | None = None):
        """`known` and `humans` come from earlier uploads, so a file with only logs can still be understood."""
        self.networks = networks or Networks()
        self.identities: dict[str, Identity] = dict(known or {})
        self.humans: set[str] = set(humans or ())                        # AWS users with a console password, SSO roles
        self.events: dict[str, Event] = {}
        self.files: dict[str, str] = {}
        self.raw_events: list[dict] = []
        self.raw: dict[str, list[dict]] = {k: [] for k in ("aws", "report", "sp", "app", "grant", "approle", "dirrole")}

    # ------------------------------------------------------------------ reading

    def load(self, folder: Path | str) -> "Inventory":
        folder = Path(folder)
        if not folder.is_dir():
            raise ValueError(f"{folder} is not a folder")
        for path in sorted(p for p in folder.rglob("*") if p.suffix.lower() in {".json", ".jsonl", ".csv"}):
            self.add(path.name, path.read_bytes())
        return self.resolve()

    def add(self, name: str, content: bytes) -> str:
        """Read one document. Returns a short description of what it was."""
        try:
            text = content.decode("utf-8-sig")
            records = self._records(text)
        except (UnicodeDecodeError, ValueError):
            self.files[name] = "not readable as JSON or CSV"
            return self.files[name]
        seen: Counter = Counter()
        for r in records:
            seen[self._route(r) if isinstance(r, dict) else "skipped"] += 1
        self.files[name] = ", ".join(f"{n:,} {k}" for k, n in seen.most_common()) or "empty"
        return self.files[name]

    @staticmethod
    def _records(text: str) -> list:
        start = text.lstrip()[:1]
        if start not in {"{", "["}:
            return list(csv.DictReader(io.StringIO(text)))
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return [json.loads(line) for line in text.splitlines() if line.strip()]
        if isinstance(doc, dict):
            if "Content" in doc and "ReportFormat" in doc:   # aws iam get-credential-report
                return list(csv.DictReader(io.StringIO(base64.b64decode(doc["Content"]).decode())))
            if isinstance(doc.get("Events"), list):          # aws cloudtrail lookup-events wraps each record in text
                return [json.loads(e["CloudTrailEvent"]) if "CloudTrailEvent" in e else e for e in doc["Events"]]
            for key in ("Records", "records", "value"):
                if isinstance(doc.get(key), list):
                    return doc[key]
            return [doc]
        return doc

    def _route(self, r: dict) -> str:
        if "UserDetailList" in r or "RoleDetailList" in r:
            self.raw["aws"].append(r)
            return "AWS account export"
        if "access_key_1_active" in r:
            self.raw["report"].append(r)
            return "credential report rows"
        if "servicePrincipalType" in r:
            self.raw["sp"].append(r)
            return "service principals"
        if "appRoleId" in r and "principalId" in r:
            self.raw["approle"].append(r)
            return "app permission assignments"
        if "roleDefinitionId" in r and "principalId" in r:
            self.raw["dirrole"].append(r)
            return "directory role assignments"
        if "clientId" in r and "scope" in r:
            self.raw["grant"].append(r)
            return "OAuth grants"
        if "signInAudience" in r and "appId" in r:
            self.raw["app"].append(r)
            return "app registrations"
        if "eventSource" in r or "activityDisplayName" in r or "servicePrincipalId" in r \
                or r.get("category") in {"MicrosoftGraphActivityLogs", "AuditEvent"}:
            self.raw_events.append(r)
            return "events"
        return "skipped"

    # ------------------------------------------------------------------ identities

    def resolve(self) -> "Inventory":
        for doc in self.raw["aws"]:
            self._aws_account(doc)
        for row in self.raw["report"]:
            self._credential_report(row)
        self._entra()
        self.by_name = {(i.provider, i.name.lower()): i.id for i in self.identities.values()}
        for r in self.raw_events:
            try:
                e = self._event(r)
            except (KeyError, TypeError, AttributeError, ValueError):
                e = None
            if e:
                self.events[e.id] = e
        self.raw_events = []
        self.raw = {k: [] for k in self.raw}
        return self

    def sorted_events(self) -> list[Event]:
        return sorted(self.events.values(), key=lambda e: (e.ts, e.id))

    def _aws_account(self, doc: dict) -> None:
        managed = {}
        for p in doc.get("Policies", []):
            for v in p.get("PolicyVersionList", []):
                if v.get("IsDefaultVersion"):
                    managed[p["Arn"]] = {"name": p["PolicyName"], "document": self._doc(v["Document"])}
        groups = {g["GroupName"]: g for g in doc.get("GroupDetailList", [])}

        def policies(holder: dict, inline: str) -> list[dict]:
            out = [{"name": p["PolicyName"], "document": self._doc(p["PolicyDocument"])} for p in holder.get(inline, [])]
            for a in holder.get("AttachedManagedPolicies", []):
                out.append(managed.get(a["PolicyArn"], {"name": a["PolicyName"], "document": {}}))
            return out

        for u in doc.get("UserDetailList", []):
            tags = {t["Key"].lower(): t["Value"] for t in u.get("Tags", [])}
            i = Identity(u["Arn"], "aws", u["UserName"], tags.get("nhi-kind", "access_key"), parse_ts(u.get("CreateDate")),
                         tags.get("owner", ""), policies=policies(u, "UserPolicyList"))
            for g in u.get("GroupList", []):
                i.policies += policies(groups.get(g, {}), "GroupPolicyList")
            self.identities[i.id] = i
        for r in doc.get("RoleDetailList", []):
            if "/aws-service-role/" in r["Arn"]:
                continue                                     # owned and managed by AWS
            if r["RoleName"].startswith("AWSReservedSSO_"):
                self.humans.add(r["Arn"])
                continue
            tags = {t["Key"].lower(): t["Value"] for t in r.get("Tags", [])}
            trust = as_list(self._doc(r.get("AssumeRolePolicyDocument", {})).get("Statement"))
            i = Identity(r["Arn"], "aws", r["RoleName"], tags.get("nhi-kind", self._role_kind(trust)),
                         parse_ts(r.get("CreateDate")), tags.get("owner", ""), policies=policies(r, "RolePolicyList"),
                         trust=trust)
            self.identities[i.id] = i

    @staticmethod
    def _doc(value) -> dict:
        """Policy documents are JSON objects in CLI output and URL-encoded strings in raw API output."""
        return json.loads(unquote(value)) if isinstance(value, str) else value or {}

    @staticmethod
    def _role_kind(trust: list[dict]) -> str:
        principals = [t["Principal"] for t in trust if isinstance(t.get("Principal"), dict)]
        services = {s for p in principals for s in as_list(p.get("Service"))}
        if services & AI_SERVICES:
            return "ai_agent"
        if services:
            return "workload"
        if any(p.get("Federated") for p in principals):
            return "pipeline"
        return "application"

    def _credential_report(self, row: dict) -> None:
        arn = row["arn"]
        if row.get("password_enabled") == "true" or arn.endswith(":root"):
            self.humans.add(arn)
            self.identities.pop(arn, None)
            return
        i = self.identities.setdefault(arn, Identity(arn, "aws", row["user"], "access_key",
                                                     parse_ts(row.get("user_creation_time"))))
        i.credentials = [
            Credential(f"{row['user']} key {n}", "access key", parse_ts(row.get(f"access_key_{n}_last_rotated")), None,
                       parse_ts(row.get(f"access_key_{n}_last_used_date")), row.get(f"access_key_{n}_active") == "true")
            for n in (1, 2) if parse_ts(row.get(f"access_key_{n}_last_rotated"))]

    def _entra(self) -> None:
        self.sp_ids: dict[str, str] = {i.object_id: i.id for i in self.identities.values() if i.object_id}
        role_names: dict[str, str] = {}
        for sp in self.raw["sp"]:
            role_names |= {r["id"]: r["value"] for r in sp.get("appRoles") or [] if r.get("value")}
            if sp.get("appOwnerOrganizationId") == "f8cdef31-a31e-4b4a-93e4-5f571e91255a":
                continue                                     # Microsoft's own services
            iid = f"azure:{sp['appId']}"
            tenant = sp.get("_tenant") or self._tenant()
            external = bool(tenant and sp.get("appOwnerOrganizationId") and sp["appOwnerOrganizationId"] != tenant)
            kind = "ai_agent" if "agentIdentity" in str(sp.get("@odata.type")) or "AIAgent" in (sp.get("tags") or []) else \
                "workload" if sp["servicePrincipalType"] == "ManagedIdentity" else "oauth_app" if external else "application"
            self.sp_ids[sp["id"]] = iid
            self.identities[iid] = Identity(
                iid, "azure", sp.get("displayName") or sp["appId"], kind, parse_ts(sp.get("createdDateTime")),
                enabled=sp.get("accountEnabled", True), credentials=self._secrets(sp), object_id=sp["id"], external=external,
                verified_publisher=(sp.get("verifiedPublisher") or {}).get("displayName") or "")
        for app in self.raw["app"]:
            i = self.identities.get(f"azure:{app['appId']}")
            if i:
                known = {c.id for c in i.credentials}
                i.credentials += [c for c in self._secrets(app) if c.id not in known]
                owners = [o.get("userPrincipalName") or o.get("displayName", "") for o in app.get("owners") or []]
                i.owner = i.owner or ", ".join(filter(None, owners))
        for a in self.raw["approle"]:
            i = self.identities.get(self.sp_ids.get(a["principalId"], ""))
            if i:
                i.roles.append(role_names.get(a["appRoleId"], a["appRoleId"]))
        for a in self.raw["dirrole"]:
            i = self.identities.get(self.sp_ids.get(a["principalId"], ""))
            if i:
                i.roles.append((a.get("roleDefinition") or {}).get("displayName") or a["roleDefinitionId"])
        for g in self.raw["grant"]:
            i = self.identities.get(self.sp_ids.get(g["clientId"], ""))
            if i:
                i.scopes += [s for s in g["scope"].split() if s not in i.scopes]

    def _tenant(self) -> str:
        """Our own tenant is the one that owns the managed identities and registered apps."""
        ours = {a["appId"] for a in self.raw["app"]}
        for sp in self.raw["sp"]:
            if sp["appId"] in ours and sp.get("appOwnerOrganizationId"):
                return sp["appOwnerOrganizationId"]
        return ""

    @staticmethod
    def _secrets(obj: dict) -> list[Credential]:
        return [Credential(c["keyId"], kind, parse_ts(c.get("startDateTime")), parse_ts(c.get("endDateTime")))
                for field, kind in (("passwordCredentials", "client secret"), ("keyCredentials", "certificate"))
                for c in obj.get(field) or []]

    # ------------------------------------------------------------------ events

    def _event(self, r: dict) -> Event | None:
        if "eventSource" in r:
            return self._cloudtrail(r)
        if "activityDisplayName" in r:
            return self._audit(r)
        if r.get("category") == "MicrosoftGraphActivityLogs":
            return self._graph(r)
        if r.get("category") == "AuditEvent":
            return self._vault(r)
        return self._signin(r)

    def _seen(self, iid: str, provider: str, name: str) -> str:
        """Identity that did something. One that is missing from the inventory is added as 'seen in logs only'."""
        if iid not in self.identities:
            self.identities[iid] = Identity(iid, provider, name)
            self.by_name[(provider, name.lower())] = iid
        return iid

    def _cloudtrail(self, r: dict) -> Event | None:
        ts, who = parse_ts(r["eventTime"]), r.get("userIdentity") or {}
        issuer = (who.get("sessionContext") or {}).get("sessionIssuer") or {}
        arn = issuer.get("arn") or who.get("arn", "")
        name = issuer.get("userName") or who.get("userName") or arn.rsplit("/", 1)[-1]
        if not ts or not arn:
            return None                                      # AWS acting for itself
        human = arn in self.humans or arn.endswith(":root") or "AWSReservedSSO_" in arn
        service = r["eventSource"].split(".")[0]
        service = SERVICE_NAMES.get(service, service)
        name_of_call = re.sub(r"\d{8}(v\d+)?$", "", r["eventName"])       # Lambda logs UpdateFunctionCode20150331v2
        error, req = r.get("errorCode") or "", r.get("requestParameters") or {}
        network, kind = self.networks.lookup(r.get("sourceIPAddress", ""))
        target = ""
        if service == "iam" and (req.get("userName") or req.get("roleName")):
            part = f"user/{req['userName']}" if req.get("userName") else f"role/{req['roleName']}"
            guess = f"arn:aws:iam::{arn.split(':')[4]}:{part}"
            target = guess if guess in self.identities else self.by_name.get(("aws", part.split("/")[1].lower()), "")
            if not target and guess not in self.humans and not error and r["eventName"] in {"CreateUser", "CreateRole"}:
                target = self._seen(guess, "aws", part.split("/")[1])
        resource = next((str(x["ARN"]) for x in r.get("resources") or [] if x.get("ARN")), "") or str(
            self._secret_arn(req.get("secretId"), r, arn) or req.get("bucketName") and f"arn:aws:s3:::{req['bucketName']}" or req.get("policyArn")
            or req.get("roleArn") or req.get("userName") or req.get("roleName") or "")
        return Event(
            r["eventID"], ts, "aws", f"{service}:{name_of_call}", service, name,
            "" if human else self._seen(arn, "aws", name), target,
            "denied" if re.search("AccessDenied|Unauthorized", error) else "failure" if error else "success",
            r.get("readOnly") if isinstance(r.get("readOnly"), bool) else bool(READ_VERBS.match(name_of_call)),
            r.get("sourceIPAddress", ""), network, kind, client_family(r.get("userAgent") or ""),
            who.get("accessKeyId", ""), resource, req)

    @staticmethod
    def _secret_arn(name: str | None, r: dict, caller: str) -> str:
        """Callers may pass a secret's name or its ARN. Always use the ARN, so patterns can match it."""
        if not name or name.startswith("arn:"):
            return name or ""
        return f"arn:aws:secretsmanager:{r.get('awsRegion', '')}:{caller.split(':')[4]}:secret:{name}"

    def _signin(self, r: dict) -> Event | None:
        ts, iid = parse_ts(r["createdDateTime"]), f"azure:{r['appId']}"
        network, kind = self.networks.lookup(r.get("ipAddress", ""))
        name = r.get("servicePrincipalName") or r.get("appDisplayName") or r["appId"]
        return Event(r["id"], ts, "azure", "signin", "signin", name, self._seen(iid, "azure", name),
                     outcome="failure" if (r.get("status") or {}).get("errorCode") else "success", read_only=True,
                     ip=r.get("ipAddress", ""), network=network, network_kind=kind,
                     credential=r.get("servicePrincipalCredentialKeyId") or "", resource=r.get("resourceDisplayName") or "")

    def _audit(self, r: dict) -> Event | None:
        ts, by = parse_ts(r["activityDateTime"]), r.get("initiatedBy") or {}
        user, app = by.get("user") or {}, by.get("app") or {}
        actor_id = self.sp_ids.get(app.get("servicePrincipalId", ""), "")
        details, target, resource = {}, "", ""
        for t in r.get("targetResources") or []:
            for p in t.get("modifiedProperties") or []:
                details[p["displayName"]] = str(p.get("newValue") or "").strip('"')
            resource = resource or t.get("displayName") or ""
            target = target or self.sp_ids.get(t.get("id", ""), "")
            if not target and t.get("type") in {"Application", "ServicePrincipal"}:
                target = self.by_name.get(("azure", (t.get("displayName") or "").lower()), "")
        ip = user.get("ipAddress") or ""
        network, kind = self.networks.lookup(ip)
        return Event(r["id"], ts, "azure", re.sub(r"\s+", " ", r["activityDisplayName"].replace("–", "-")), "entra",
                     user.get("userPrincipalName") or app.get("displayName") or "Microsoft", actor_id, target,
                     "success" if r.get("result", "success") == "success" else "failure", False, ip, network, kind,
                     resource=resource, details=details)

    def _graph(self, r: dict) -> Event | None:
        p = r["properties"]
        if not p.get("appId") or p.get("userId") or p.get("UserId"):
            return None                                      # a person using an app, not the app itself
        parts = [x for x in urlsplit(p["requestUri"]).path.split("/") if x and not GRAPH_IDS.match(x)]
        noun = parts[-1] if parts else "root"
        iid = f"azure:{p['appId']}"
        name = self.identities[iid].name if iid in self.identities else p["appId"]
        network, kind = self.networks.lookup(p.get("ipAddress", ""))
        code = int(p.get("responseStatusCode") or 200)
        return Event(p.get("requestId") or digest(r["time"], p["appId"], p["requestUri"]), parse_ts(r["time"]), "azure",
                     f"graph:{p['requestMethod']} {noun}", f"graph:{noun}", name, self._seen(iid, "azure", name),
                     outcome="denied" if code in (401, 403) else "failure" if code >= 400 else "success",
                     read_only=p["requestMethod"] == "GET", ip=p.get("ipAddress", ""), network=network, network_kind=kind,
                     agent=client_family(p.get("userAgent") or ""), resource=unquote(urlsplit(p["requestUri"]).path))

    def _vault(self, r: dict) -> Event | None:
        claim = (r.get("identity") or {}).get("claim") or {}
        if not claim.get("appid") or claim.get("upn"):
            return None
        iid, ip = f"azure:{claim['appid']}", (r.get("callerIpAddress") or "").split(":")[0]
        name = self.identities[iid].name if iid in self.identities else claim["appid"]
        network, kind = self.networks.lookup(ip)
        code = int((r.get("properties") or {}).get("httpStatusCode") or 200)
        resource = (r.get("properties") or {}).get("id") or r.get("resourceId", "")
        return Event(digest(r["time"], r["operationName"], r.get("correlationId"), resource, ip), parse_ts(r["time"]), "azure",
                     f"keyvault:{r['operationName']}", "keyvault", name, self._seen(iid, "azure", name),
                     outcome="denied" if code in (401, 403) else "success", read_only="Get" in r["operationName"],
                     ip=ip, network=network, network_kind=kind,
                     resource=resource)
