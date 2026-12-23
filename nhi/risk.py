"""The risk engine: five factors, one score, and the reasons for it.

    risk = how likely it is to be abused  x  how much damage that would do

Damage comes from permission level and resource sensitivity. Likelihood comes from credential age, activity pattern
and behaviour. Each factor is 0 to 100 and carries its reasons, and the engine works out how far the score would fall
if that factor were fixed. That number is what tells an analyst where to start.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from .model import SEVERITIES, Event, Finding, Identity
from .permissions import Access
from .rules import RULES

FACTORS = {"permissions": "Permission level", "sensitivity": "Resource sensitivity", "credentials": "Credential age",
           "activity": "Activity pattern", "behaviour": "Behaviour"}
SEVERITY_WEIGHT = {"low": 0.08, "medium": 0.30, "high": 0.55, "critical": 0.80}
EVERY_IDENTITY = 0.20                  # any credential can leak, however well it is looked after
INVESTIGATE = 50                       # behaviour at or above this needs a person to look at it


@dataclass
class Factor:
    value: int = 0
    reasons: list[str] = field(default_factory=list)
    saves: int = 0                     # points the total would drop if this factor were zero

    def add(self, points: int, reason: str) -> None:
        self.value = min(100, self.value + points)
        self.reasons.append(reason)


@dataclass
class Risk:
    score: int
    level: str
    factors: dict[str, Factor]
    investigate: bool


def level_of(score: int) -> str:
    return "critical" if score >= 80 else "high" if score >= 60 else "medium" if score >= 35 else "low"


def combine(v: dict[str, int]) -> int:
    safe = (1 - EVERY_IDENTITY) * (1 - 0.6 * v["credentials"] / 100) * (1 - 0.5 * v["activity"] / 100) \
        * (1 - v["behaviour"] / 100)
    top, other = max(v["permissions"], v["sensitivity"]), min(v["permissions"], v["sensitivity"])
    damage = (0.85 * top + 0.15 * other) / 100
    return round(100 * (1 - safe) * (0.45 + 0.55 * damage))


def days_since(ts: datetime | None, now: datetime) -> int | None:
    return (now - ts).days if ts else None


def posture(i: Identity, a: Access, last_seen: datetime | None, window_days: int, now: datetime) -> list[Finding]:
    """Weaknesses that exist whether or not anyone is using them."""
    out = []

    def add(rule: str, severity: str, summary: str) -> None:
        out.append(Finding(rule, severity, i.id, now, summary))

    active = [c for c in i.credentials if c.active and not (c.expires and c.expires < now)]
    ages = [d for c in active if (d := days_since(c.created, now)) is not None]
    if a.admin:
        add("NHI-P01", "high", a.label[0].upper() + a.label[1:])
    elif a.escalation:
        add("NHI-P02", "high", f"It can {a.escalation[0]}" + (f", among {len(a.escalation)} ways" if len(a.escalation) > 1 else ""))
    if a.everything:
        add("NHI-P03", "medium", "Allowed to use every AWS service")
    elif len(a.unused) >= 2 and len(a.unused) * 2 >= len(a.granted):
        add("NHI-P03", "medium", f"{len(a.unused)} of {len(a.granted)} not used in {window_days} days: {', '.join(a.unused[:6])}")
    if ages and max(ages) > 90:
        add("NHI-P04", "high" if max(ages) > 365 else "medium" if max(ages) > 180 else "low",
            f"{max(ages)} days old" + (", and AWS keys never expire" if i.provider == "aws" else ""))
    if i.enabled and (active or i.trust) and last_seen is None and window_days >= 30 and i.kind != "oauth_app":
        add("NHI-P05", "medium", f"No activity in the {window_days} days of logs")
    if not i.owner and not i.external and i.kind != "unknown":
        add("NHI-P06", "low", "No owner tag or app owner")
    if a.outsiders:
        add("NHI-P07", "high", "Can be used by " + "; ".join(a.outsiders))
    if len(active) > 1:
        add("NHI-P08", "low", f"{len(active)} active credentials")
    if i.external and not i.verified_publisher and a.sensitive:
        add("NHI-P09", "medium", f"Holds {', '.join(i.scopes + i.roles)}")
    return out


def assess(i: Identity, a: Access, found: list[Finding], events: list[Event], sensitive_used: set[str],
           window_days: int, now: datetime) -> Risk:
    f = {name: Factor() for name in FACTORS}
    by_rule = {x.rule: x for x in found}

    f["permissions"].add(a.level, a.label[0].upper() + a.label[1:])
    if a.escalation and not a.admin:
        f["permissions"].reasons.append("It can " + "; ".join(a.escalation[:3]))

    if a.admin:
        f["sensitivity"].add(85, "Administrators can reach everything")
    elif a.sensitive:
        f["sensitivity"].add(min(80, 35 + 15 * len(a.sensitive)), "Can open " + ", ".join(a.sensitive[:4]))
    if sensitive_used:
        f["sensitivity"].add(15, f"Opened {len(sensitive_used)} sensitive resource{'s' * (len(sensitive_used) > 1)} in the logs")
    if not f["sensitivity"].reasons:
        f["sensitivity"].reasons.append("No access to anything marked sensitive")

    c = f["credentials"]
    active = [x for x in i.credentials if x.active and not (x.expires and x.expires < now)]
    if not active:
        c.reasons.append("Uses short-lived credentials" if i.trust or i.kind == "workload" else "No active credential on record")
    else:
        age = max((d for x in active if (d := days_since(x.created, now)) is not None), default=0)
        c.add(70 if age > 365 else 45 if age > 180 else 20 if age > 90 else 0, f"Oldest active credential is {age} days old")
        if i.provider == "aws":
            c.add(10, "AWS access keys don't expire")
        elif any(x.expires and x.created and (x.expires - x.created).days > 730 for x in active):
            c.add(10, "A secret is valid for more than two years")
        if len(active) > 1:
            c.add(10, f"{len(active)} credentials are active")

    t = f["activity"]
    for rule, points in (("NHI-P05", 50), ("NHI-P07", 50), ("NHI-P03", 30), ("NHI-P09", 30), ("NHI-P06", 10)):
        if rule in by_rule:
            t.add(points, by_rule[rule].summary if rule in {"NHI-P05", "NHI-P06", "NHI-P07"} else
                  f"{RULES[rule].title}: {by_rule[rule].summary}")
    if not t.reasons:
        t.reasons.append(f"{len(events):,} events in {window_days} days, and it uses most of what it was given")

    strongest: dict[str, Finding] = {}
    for x in found:
        group = RULES[x.rule].group
        if group != "posture" and (group not in strongest or
                                   SEVERITIES.index(x.severity) > SEVERITIES.index(strongest[group].severity)):
            strongest[group] = x
    calm = 1.0
    for x in strongest.values():
        calm *= 1 - SEVERITY_WEIGHT[x.severity]
    b = f["behaviour"]
    b.value = round(100 * (1 - calm))
    b.reasons = [x.summary for x in strongest.values()] or ["Nothing unusual"]

    values = {k: x.value for k, x in f.items()}
    score = combine(values)
    for name, x in f.items():
        x.saves = score - combine({**values, name: 0})
    return Risk(score, level_of(score), f, b.value >= INVESTIGATE)
