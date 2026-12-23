"""Inventory and events in, scored identities out."""
from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from fnmatch import fnmatchcase
from pathlib import Path

from .detect import Detector, Settings
from .ingest import DATA, Inventory, Networks
from .model import Event, Finding, Identity
from .permissions import Access, analyse
from .risk import Risk, assess, posture


@dataclass
class Case:
    """Everything known about one identity."""
    identity: Identity
    access: Access
    risk: Risk
    findings: list[Finding]
    events: list[Event]

    @property
    def behaviour(self) -> list[Finding]:
        return [f for f in self.findings if not f.rule.startswith("NHI-P")]

    @property
    def weaknesses(self) -> list[Finding]:
        return [f for f in self.findings if f.rule.startswith("NHI-P")]


@dataclass
class Result:
    cases: list[Case] = field(default_factory=list)          # highest risk first
    first: datetime | None = None
    last: datetime | None = None
    start: datetime | None = None                            # behaviour is judged from here on
    total_events: int = 0

    @property
    def window_days(self) -> int:
        return (self.last - self.first).days + 1 if self.first and self.last else 0


def sensitive_patterns(path: Path | str | None = None) -> list[str]:
    return json.loads(Path(path or DATA / "sensitive.json").read_text(encoding="utf-8"))["sensitive_resources"]


def assess_all(identities: dict[str, Identity], events: list[Event], baseline_days: int = 30,
               sensitive: list[str] | None = None, settings: Settings | None = None) -> Result:
    sensitive = sensitive_patterns() if sensitive is None else sensitive
    if not identities:
        return Result()
    now = max([e.ts for e in events] or [i.created for i in identities.values() if i.created] or [datetime.min])
    first = events[0].ts if events else now
    start = first + timedelta(days=baseline_days)
    found = Detector(identities, sensitive, start, first, settings).run(events)
    by_id, raised, trouble = defaultdict(list), defaultdict(list), {}
    for e in events:
        if e.identity:
            by_id[e.identity].append(e)
    for f in found:
        raised[f.identity].append(f)
        if f.severity != "low":
            trouble.setdefault(f.identity, f.ts)             # findings are in time order, so this is the first one
    access = analyse(identities, [e for e in events if e.identity not in trouble or e.ts < trouble[e.identity]], sensitive)
    window = (now - first).days + 1 if events else 0
    cases = []
    for key, i in identities.items():
        mine, a = by_id[key], access[key]
        findings = raised[key] + posture(i, a, mine[-1].ts if mine else None, window, now)
        opened = {p for e in mine if e.outcome == "success" for p in sensitive if fnmatchcase(e.resource.lower(), p.lower())}
        cases.append(Case(i, a, assess(i, a, findings, mine, opened, window, now), findings, mine))
    cases.sort(key=lambda c: (-c.risk.investigate, -c.risk.score, c.identity.name))
    return Result(cases, first, now, start, len(events))


def analyse_folder(folder: Path | str, baseline_days: int = 30, networks: Path | str | None = None,
                   sensitive: Path | str | None = None) -> tuple[Result, Inventory]:
    inv = Inventory(Networks(networks)).load(folder)
    return assess_all(inv.identities, inv.sorted_events(), baseline_days, sensitive_patterns(sensitive)), inv
