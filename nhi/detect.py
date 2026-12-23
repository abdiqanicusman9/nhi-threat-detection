"""Behaviour detections. Learn how each identity works, then flag what doesn't fit.

An event is compared with the profile first and added to it afterwards. Events that raise something serious are never
added, and neither is anything else from the same address, so an attacker can't become normal by carrying on.
"""
from __future__ import annotations

import json
import re
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fnmatch import fnmatchcase

from .model import SEVERITIES, Event, Finding, Identity
from .permissions import ENTRA_ADMIN, ENTRA_ESCALATION, Policy, friendly


@dataclass
class Settings:
    dormant: timedelta = timedelta(days=30)
    history_days: int = 5                       # days of activity needed before "new" means anything
    two_places: timedelta = timedelta(hours=2)
    probe_window: timedelta = timedelta(minutes=30)
    probe_denied: int = 5
    probe_new_calls: int = 6
    volume_floor: int = 60
    volume_factor: float = 3.0


HUMAN_TOOLS = {"AWS CLI", "AWS console", "Azure CLI", "PowerShell", "curl", "Web browser", "Python script"}
OUTSIDE = {"hosting", "isp", "unknown"}
POWER_SERVICES = {"iam", "sts", "secretsmanager", "organizations", "keyvault", "kms", "graph:servicePrincipals",
                  "graph:applications", "graph:directoryRoles"}
GRANTS = {"iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy", "iam:PutRolePolicy",
          "iam:CreatePolicyVersion", "Add app role assignment to service principal", "Add member to role"}
NEW_CREDENTIAL = {"iam:CreateAccessKey", "Add service principal credentials",
                  "Update application - Certificates and secrets management"}
NEW_IDENTITY = {"iam:CreateUser", "iam:CreateRole", "Add service principal", "Add application"}
DATA_SCOPE = re.compile(r"\b(Mail|Files|Sites|Chat|Notes)\.\S*")
VOLUME = {"s3:GetObject", "secretsmanager:GetSecretValue", "dynamodb:Scan", "dynamodb:GetItem", "graph:GET messages",
          "graph:GET content", "graph:GET children"}


@dataclass
class Profile:
    days: set = field(default_factory=set)
    networks: set = field(default_factory=set)
    agents: set = field(default_factory=set)
    services: set = field(default_factory=set)
    actions: set = field(default_factory=set)
    sensitive: set = field(default_factory=set)
    volume: Counter = field(default_factory=Counter)
    last: datetime | None = None


class Detector:
    def __init__(self, identities: dict[str, Identity], sensitive: list[str], start: datetime, first_log: datetime,
                 settings: Settings | None = None):
        """Events before `start` are only learned from. `first_log` is where the logs begin."""
        self.ids, self.sensitive, self.start, self.first_log = identities, sensitive, start, first_log
        self.cfg = settings or Settings()
        self.profiles: dict[str, Profile] = defaultdict(Profile)
        self.actor_history: dict[str, Counter] = defaultdict(Counter)       # who normally makes which changes
        self.findings: dict[str, Finding] = {}
        self.windows: dict[tuple, deque] = defaultdict(deque)
        self.credential_seen: dict[tuple[str, str], datetime] = {}
        self.bad_ips: set[str] = set()
        self.serious = False

    def run(self, events: list[Event]) -> list[Finding]:
        for e in events:
            self.serious = False
            if e.ts >= self.start:
                self.changes(e)
                if e.identity:
                    self.use(e, self.profiles[e.identity])
            self.learn(e)
        return sorted(self.findings.values(), key=lambda f: f.ts)

    def learn(self, e: Event) -> None:
        if e.identity:
            self.profiles[e.identity].last = e.ts            # being active is a fact, whoever did it
        if self.serious or e.ip in self.bad_ips or e.outcome != "success":
            return
        self.actor_history[e.actor][e.action] += 1
        if e.identity:
            p = self.profiles[e.identity]
            p.days.add(e.ts.date())
            p.services.add(e.service)
            p.actions.add(e.action)
            p.networks |= {e.network} - {""}
            p.agents |= {e.agent} - {""}
            p.sensitive |= {self.sensitive_name(e)} - {""}
            p.volume[e.ts.date()] += e.action in VOLUME

    def add(self, rule: str, severity: str, identity: str, e: Event, summary: str, key: str = "", events=None,
            running: bool = False) -> None:
        """Raise a finding, or extend the one that is already open. `running` summaries follow the latest event."""
        new = Finding(rule, severity, identity, e.ts, summary, key, list(events or [e]))
        old = self.findings.setdefault(new.fingerprint, new)
        if old is not new:
            known = {x.id for x in old.events}
            old.events += [x for x in new.events if x.id not in known]
            step = SEVERITIES.index(severity) - SEVERITIES.index(old.severity)
            if step > 0:
                old.severity = severity
            if step > 0 or running:
                old.summary = summary
        if severity in {"high", "critical"}:
            self.serious = True
            if e.network_kind in OUTSIDE and e.network not in self.profiles[e.identity].networks:
                self.bad_ips.add(e.ip)

    def recent(self, name: str, e: Event) -> deque:
        q = self.windows[(name, e.identity)]
        q.append(e)
        while e.ts - q[0].ts > self.cfg.probe_window:
            q.popleft()
        return q

    def sensitive_name(self, e: Event) -> str:
        if e.outcome != "success" or not e.resource:
            return ""
        r = e.resource.lower()
        return next((p for p in self.sensitive if fnmatchcase(r, p.lower())), "")

    # ------------------------------------------------------------------ how the identity is used

    def use(self, e: Event, p: Profile) -> None:
        i = self.ids[e.identity]
        known = len(p.days) >= self.cfg.history_days
        woke = self.known(f"NHI-101|{i.id}|")
        where = f"{e.network} ({e.ip})" if e.network else "the cloud provider"
        outside = e.network_kind in OUTSIDE

        # Dormant: quiet since its last event, or since the logs began if it has none and is older than that
        quiet_since = p.last or (self.first_log if i.created and i.created < self.first_log else None)
        if quiet_since and e.ts - quiet_since >= self.cfg.dormant:
            days = (e.ts - quiet_since).days
            self.add("NHI-101", "high" if outside and e.network not in p.networks else "medium", i.id, e,
                     f"First activity in {'' if p.last else 'at least '}{days} days, from {where}")
            woke = True                                      # after a long silence, everything it does is worth a look

        if known and e.network and e.network not in p.networks:
            usual = ", ".join(sorted(p.networks)[:3]) or "the cloud provider's own services"
            severity = "high" if outside else "medium" if e.network_kind == "cloud" else "low"
            self.add("NHI-102", severity, i.id, e, f"Used from {where}. Until now always {usual}", key=e.network)
        if e.credential and e.network:
            for (cred, net), ts in list(self.credential_seen.items()):
                if cred == e.credential and net != e.network and e.ts - ts <= self.cfg.two_places \
                        and not {net, e.network} <= p.networks and known:
                    odd = e.network if e.network not in p.networks else net
                    self.add("NHI-103", "critical" if outside or odd != e.network else "medium", i.id, e,
                             f"Used from {net} and {e.network} within "
                             f"{max(1, round((e.ts - ts).total_seconds() / 60))} minutes", key="|".join(sorted((net, e.network))))
            self.credential_seen[(e.credential, e.network)] = e.ts
        if known and e.agent in HUMAN_TOOLS and e.agent not in p.agents and p.agents:
            self.add("NHI-104", "medium", i.id, e, f"{e.agent} instead of {', '.join(sorted(p.agents))}", key=e.agent)

        if known and e.service not in p.services and e.action != "signin":
            day = str(e.ts.date())                           # one finding a day, listing everything new
            old = self.findings.get(f"NHI-301|{i.id}|{day}")
            calls = list(dict.fromkeys([x.action for x in old.events] if old else []) | {e.action: None})
            listed = ", ".join(calls[:4]) + (f" and {len(calls) - 4} more" if len(calls) > 4 else "")
            if i.kind == "ai_agent":
                self.add("NHI-301", "high", i.id, e, f"The agent called {listed}. Its tools have only ever used "
                         f"{', '.join(sorted(p.services - {'signin'}))}. Look for instructions hidden in what it was reading",
                         key=day, running=True)
            else:
                self.add("NHI-301", "high" if e.service in POWER_SERVICES and outside else "medium", i.id, e,
                         f"First use of {listed}", key=day, running=True)
        name = self.sensitive_name(e)
        if (known or woke) and name and name not in p.sensitive:
            risky = outside and e.network not in p.networks or i.kind == "ai_agent"
            self.add("NHI-302", "high" if risky else "medium", i.id, e, f"Opened {friendly(e.resource)}", key=name)

        if e.outcome == "denied":
            q = self.recent("denied", e)
            if len(q) >= self.cfg.probe_denied and len({x.action for x in q}) >= 3:
                self.add("NHI-303", "medium", i.id, e, f"{len(q)} calls refused within 30 minutes", events=q, running=True)
        elif known and e.read_only and e.action not in p.actions:
            q = self.recent("new", e)
            names = {x.action for x in q}
            if len(names) >= self.cfg.probe_new_calls:
                self.add("NHI-303", "high" if outside else "medium", i.id, e,
                         f"{len(names)} kinds of read calls it never made before, within 30 minutes", events=q, running=True)

        if (known or woke) and e.action in VOLUME and e.outcome == "success":
            day = e.ts.date()
            q = self.windows[("volume", i.id)]
            q.append(e)
            while q[0].ts.date() != day:
                q.popleft()
            busiest = max((n for d, n in p.volume.items() if d != day), default=0)
            if len(q) > max(self.cfg.volume_floor, self.cfg.volume_factor * busiest):
                self.add("NHI-304", "high", i.id, e, f"{len(q)} reads on {day:%d %b}. The busiest day before had {busiest}",
                         key=str(day), events=[e] if self.known(f"NHI-304|{i.id}|{day}") else q, running=True)

    def known(self, fingerprint: str) -> bool:
        return fingerprint in self.findings

    # ------------------------------------------------------------------ changes made to identities

    def changes(self, e: Event) -> None:
        if e.outcome != "success" or e.action not in GRANTS | NEW_CREDENTIAL | NEW_IDENTITY | {"Consent to application"}:
            return
        # Someone who has made this kind of change several times before, from a place that isn't strange, is doing their job.
        routine = self.actor_history[e.actor][e.action] >= 2 and e.network_kind not in OUTSIDE
        own = bool(e.identity) and e.identity == e.target
        # Machines rarely make these changes, and neither do people on a home connection or a rented server.
        odd = "high" if e.identity or e.network_kind in OUTSIDE else "medium"
        target = self.ids[e.target].name if e.target in self.ids else e.resource.rsplit("/", 1)[-1] or "an unknown identity"
        who = "itself" if own else target
        subjects = {x for x in (e.target, e.identity) if x}

        def both(rule: str, severity: str, passive: str, active: str) -> None:
            for s in subjects:
                self.add(rule, severity, s, e, active if s == e.identity else passive, key=e.target or e.resource)

        if e.action in GRANTS:
            role = self.admin_role(e)
            if role:
                severity = "critical" if own or (not routine and e.network_kind in OUTSIDE) else "medium" if routine else "high"
                both("NHI-201", severity, f"{e.actor} gave it {role}", f"Gave {role} to {who}")
        elif e.action in NEW_CREDENTIAL:
            severity = "low" if routine else odd
            both("NHI-202", severity, f"{e.actor} added a credential from {e.network or 'the cloud provider'}",
                 f"Added a credential to {who}")
        elif e.action in NEW_IDENTITY:
            severity = "low" if routine else odd
            both("NHI-203", severity, f"Created by {e.actor}", f"Created {who}")
        elif e.target in self.ids:
            scopes = DATA_SCOPE.findall(e.details.get("ConsentAction.Permissions", ""))
            app = self.ids[e.target]
            if scopes:
                self.add("NHI-204", "high" if app.external and not app.verified_publisher else "low", app.id, e,
                         f"{e.actor} allowed it to use {e.details['ConsentAction.Permissions'].strip()}. Publisher: "
                         f"{app.verified_publisher or 'not verified'}")

    @staticmethod
    def admin_role(e: Event) -> str:
        """Name of the administrator role in a grant, or an empty string for a harmless one."""
        if e.provider == "azure":
            name = e.details.get("AppRole.Value") or e.details.get("Role.DisplayName") or ""
            return name if name in ENTRA_ADMIN or name in ENTRA_ESCALATION else ""
        document = e.details.get("policyDocument")
        if document:
            try:
                return "a policy with full access" if Policy([{"document": json.loads(document)}]).admin else ""
            except (ValueError, TypeError, AttributeError):
                return ""
        name = str(e.details.get("policyArn", "")).rsplit("/", 1)[-1]
        return name if name in {"AdministratorAccess", "IAMFullAccess"} else ""
