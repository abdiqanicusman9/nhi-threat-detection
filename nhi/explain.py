"""Turn a scored identity into an investigation: why it is dangerous, what happened, and what to do, in plain words.

The result is a plain dictionary, so the HTML report, the Markdown export, the API and the database all use the same one.
"""
from __future__ import annotations

import re
from datetime import datetime

from .engine import Case, Result
from .model import KINDS, SEVERITIES
from .permissions import friendly, smaller_policy
from .risk import FACTORS
from .rules import RULES

SAFE = re.compile(r"^[\w+=,.@-]{1,128}$")
FIXES = {"permissions": "Removing its strongest permissions", "sensitivity": "Taking away its access to sensitive data",
         "credentials": "Replacing its credential", "activity": "Cleaning up what isn't used"}


def safe(name: str, placeholder: str = "<name>") -> str:
    """Names come from logs and end up in commands people paste, so anything unusual is left out."""
    return name if SAFE.match(name) else placeholder


def day(ts: datetime | None) -> str:
    return f"{ts.day} {ts:%b %Y}" if ts else "unknown"


def clock(ts: datetime) -> str:
    return f"{ts.day} {ts:%b %H:%M:%S}"


def lower_first(text: str) -> str:
    return text if text[:2].isupper() else text[:1].lower() + text[1:]


def why(c: Case) -> list[str]:
    """A few sentences an analyst could read out in a meeting."""
    i, r = c.identity, c.risk
    article = "an" if KINDS[i.kind][0] == "A" else "a"
    owner = f" owned by {i.owner}" if i.owner else " with no recorded owner" if i.kind != "unknown" and not i.external else ""
    cloud = "AWS" if i.provider == "aws" else "Entra ID"
    label = c.access.label
    access = f"It {label}" if label.startswith("can ") else f"It has {'an' if label[0] in 'aeiou' else 'a'} {label}'s rights" \
        if label == "full administrator" else f"Its access: {label}"
    lines = [f"{i.name} shows up in the {cloud} logs but isn't in the inventory, so it may have been deleted." if i.kind == "unknown"
             else f"{i.name} is {article} {lower_first(KINDS[i.kind])} in {cloud}{owner}. {access}."]
    serious = sorted(c.behaviour, key=lambda f: (-SEVERITIES.index(f.severity), f.ts))
    if r.investigate:
        first, worst = min(c.behaviour, key=lambda f: f.ts), serious[0]
        text = f"It started on {clock(first.ts)} UTC: {lower_first(first.summary)}."
        if worst is not first:
            text += f" The most serious finding is \"{RULES[worst.rule].title.lower()}\": {lower_first(worst.summary)}."
        lines.append(text + " " + RULES[worst.rule].danger)
    elif serious and serious[0].severity != "low":
        lines.append(f"One thing stands out: {lower_first(serious[0].summary)}. On its own that isn't enough to call it an attack.")
    else:
        lines.append("Nothing in its behaviour looks like an attack. The score comes from how it is set up."
                     if r.score >= 35 else "Nothing about it stands out.")
    if c.access.path:
        lines.append(f"The direct permissions look small, but it can switch into {' and then '.join(c.access.path)}, and that role is what counts.")
    name, best = max(((k, f) for k, f in r.factors.items() if k in FIXES), key=lambda kv: kv[1].saves)
    if best.saves >= 5:
        lines.append(f"{FIXES[name]} would bring the score down by {best.saves} points"
                     + (", whatever the explanation turns out to be." if r.investigate else f", from {r.score} to {r.score - best.saves}."))
    return lines


def steps(c: Case, zone=None) -> list[dict]:
    """What to do, most urgent first, with a command where one exists."""
    i, rules, out = c.identity, {f.rule for f in c.behaviour if f.severity != "low"}, []
    name, app = safe(i.name), safe(i.id.removeprefix("azure:"), "<app id>")
    is_role = ":role/" in i.id

    def add(what: str, command: str = "") -> None:
        out.append({"what": what, "command": command})

    if c.risk.investigate:
        if i.provider == "azure":
            add("Stop it from signing in while you investigate", f"az ad sp update --id {app} --set accountEnabled=false")
        elif is_role:
            add("Cancel every session that is open now. New ones still work, so the service can recover",
                f"aws iam put-role-policy --role-name {name} --policy-name CancelOpenSessions --policy-document "
                '\'{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*","Condition":'
                '{"DateLessThan":{"aws:TokenIssueTime":"<time now, for example 2026-11-01T10:00:00Z>"}}}]}\'')
        else:
            add("Turn off its access key. Don't delete it yet, you may need it as evidence",
                f"aws iam update-access-key --user-name {name} --access-key-id <key id> --status Inactive")
        if "NHI-201" in rules and i.provider == "aws":
            for f in c.behaviour:
                if f.rule == "NHI-201":
                    e = f.events[-1]
                    who, arn = e.details.get("userName") or e.details.get("roleName") or "", str(e.details.get("policyArn", ""))
                    kind = "user" if e.details.get("userName") else "role"
                    if arn:
                        add("Take back the administrator rights", f"aws iam detach-{kind}-policy --{kind}-name {safe(who)} --policy-arn "
                            + (arn if re.fullmatch(r"arn:aws:iam::\w+:policy/[\w+=,.@/-]+", arn) else "<policy arn>"))
        if "NHI-202" in rules and i.provider == "azure" and i.credentials:
            newest = max(i.credentials, key=lambda k: k.created or datetime.min.replace(tzinfo=zone))
            add("Delete the credential that was added", f"az ad app credential delete --id {app} --key-id {safe(newest.id, '<key id>')}")
        if i.kind == "ai_agent":
            add("Read the conversation or document the agent was working on just before the first finding, and look for instructions hidden in it")
            add("Limit its tools to a fixed list and give each tool its own small permission")
        if "NHI-204" in rules:
            add("Withdraw the permission people gave the app", "Get-MgOauth2PermissionGrant -Filter \"clientId eq '<service principal id>'\" "
                "| ForEach-Object { Remove-MgOauth2PermissionGrant -OAuth2PermissionGrantId $_.Id }")
            add("Block unverified apps, so employees can't approve the next one themselves")
        ips = sorted({e.ip for f in c.behaviour for e in f.events if e.network_kind in {"hosting", "isp", "unknown"}})
        start = min(f.ts for f in c.behaviour)
        secrets = sorted({friendly(e.resource).removeprefix("secret ") for e in c.events if e.ts >= start and e.outcome == "success"
                          and (":secret:" in e.resource or "/secrets/" in e.resource) and (not ips or e.ip in ips)})
        if secrets:
            add(f"Change the secrets it read: {', '.join(secrets)}")
        if ips:
            add(f"Search every other log for {', '.join(ips)}")
        if not i.owner:
            add("Find out who uses it. There's no owner on record, so ask whoever created it")
        else:
            add(f"Ask {i.owner} whether they recognise the activity")
    weak = {f.rule: f for f in c.weaknesses}
    if "NHI-P05" in weak:
        add("Turn it off for two weeks, then delete it if nobody complains")
    elif "NHI-P04" in weak:
        add("Replace the credential, and set a date for the next time")
    if "NHI-P07" in weak:
        add("Tighten the trust policy: " + lower_first(weak["NHI-P07"].summary))
    if c.access.path:
        add(f"Decide whether it still needs to switch into {c.access.path[-1]}")
    elif {"NHI-P01", "NHI-P02", "NHI-P03"} & set(weak) and "NHI-P05" not in weak:
        add("Replace its permissions with a smaller set" + (" (a starting point is below)" if i.provider == "aws" else ""))
    return out


def describe(c: Case, result: Result) -> dict:
    i, r = c.identity, c.risk
    zone = result.last.tzinfo if result.last else None
    trouble = min((f.ts for f in c.behaviour if f.severity != "low"), default=None)
    calm = [e for e in c.events if trouble is None or e.ts < trouble]          # learn the policy from before it went wrong
    wide = {"NHI-P01", "NHI-P02", "NHI-P03"} & {f.rule for f in c.weaknesses}
    evidence = sorted({e.id: e for f in c.behaviour for e in f.events}.values(), key=lambda e: e.ts)
    return {
        "id": i.id, "name": i.name, "kind": KINDS[i.kind], "provider": i.provider, "owner": i.owner, "enabled": i.enabled,
        "created": day(i.created), "score": r.score, "level": r.level, "investigate": r.investigate,
        "why": why(c),
        "factors": [{"key": k, "name": FACTORS[k], "value": f.value, "saves": f.saves, "reasons": f.reasons} for k, f in r.factors.items()],
        "access": {"level": c.access.level, "label": c.access.label, "path": c.access.path, "sensitive": c.access.sensitive,
                   "unused": c.access.unused, "granted": sorted(c.access.granted)},
        "credentials": [{"kind": k.kind, "id": k.id, "created": day(k.created), "expires": day(k.expires) if k.expires else "never",
                         "active": k.active} for k in i.credentials],
        "findings": [{"rule": f.rule, "title": RULES[f.rule].title, "severity": f.severity, "time": f.ts.isoformat(), "clock": clock(f.ts),
                      "summary": f.summary, "danger": RULES[f.rule].danger, "innocent": RULES[f.rule].innocent,
                      "techniques": list(RULES[f.rule].techniques), "events": len(f.events), "fingerprint": f.fingerprint,
                      "posture": f.rule.startswith("NHI-P")}
                     for f in sorted(c.findings, key=lambda f: (f.rule.startswith("NHI-P"), f.ts, -SEVERITIES.index(f.severity)))],
        "steps": steps(c, zone),
        "policy": smaller_policy(calm) if i.provider == "aws" and wide and calm else None,
        "evidence": [{"clock": clock(e.ts), "actor": e.actor, "action": e.action, "outcome": e.outcome, "resource": e.resource,
                      "from": f"{e.network} ({e.ip})" if e.network else e.ip, "agent": e.agent} for e in evidence[:150]],
        "evidence_total": len(evidence), "events": len(c.events),
        "last_seen": clock(c.events[-1].ts) if c.events else "never, in these logs",
    }


def to_markdown(d: dict) -> str:
    """The same investigation as text, for a ticket."""
    out = [f"# {d['name']}: risk {d['score']} of 100 ({d['level']})", ""]
    out += ["Needs investigation." if d["investigate"] else "No sign of an attack.", "", *[f"{x}\n" for x in d["why"]], "## Risk", ""]
    out += [f"- {f['name']}: {f['value']} of 100. {'. '.join(f['reasons'])}" for f in d["factors"]]
    happened = [f for f in d["findings"] if not f["posture"]]
    if happened:
        out += ["", "## What happened (UTC)", ""]
        out += [f"- {f['clock']} [{f['severity']}] {f['title']}. {f['summary']}"
                + (f" ({', '.join(f['techniques'])})" if f["techniques"] else "") for f in happened]
    if d["steps"]:
        out += ["", "## What to do", ""]
        for n, s in enumerate(d["steps"], 1):
            out += [f"{n}. {s['what']}"] + ([f"   `{s['command']}`"] if s["command"] else [])
    return "\n".join(out) + "\n"
