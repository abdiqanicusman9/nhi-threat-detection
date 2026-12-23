"""Measure the engine on simulated tenants whose attacks are labelled."""
from __future__ import annotations

import tempfile
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from datetime import datetime
from pathlib import Path
from statistics import median

from .engine import Result, analyse_folder
from .simulate import BASELINE_DAYS, DAYS, Simulator


def judge(result: Result, sim: Simulator) -> dict:
    """Compare one run with its labels.

    An attack counts as found when an identity it used is marked for investigation because of one of its own events.
    Any other identity marked for investigation is a false alarm.
    """
    names = {c.identity.name: c for c in result.cases}
    attacked = {n for s in sim.scenarios.values() for n in s["identities"]}
    by_score = sorted(names, key=lambda n: -names[n].risk.score)
    by_permission = sorted(names, key=lambda n: -names[n].access.level)
    attacks = {}
    for sid, s in sim.scenarios.items():
        seen = [f for n in s["identities"] if n in names for f in names[n].behaviour
                if any(sim.labels.get(e.id) == sid for e in f.events)]
        found = any(names[n].risk.investigate for n in s["identities"] if n in names) and bool(seen)
        first = min((f.ts for f in seen), default=None)
        minutes = max(0.0, (first - datetime.fromisoformat(s["start"])).total_seconds() / 60) if first else None
        attacks[sid] = {"title": s["title"], "found": found, "hint": bool(seen) and not found, "minutes": minutes if found else None,
                        "rank": min(by_score.index(n) + 1 for n in s["identities"]),
                        "permission_rank": min(by_permission.index(n) + 1 for n in s["identities"])}
    false = [c for c in result.cases if c.risk.investigate and c.identity.name not in attacked]
    return {"attacks": attacks, "events": result.total_events, "identities": len(result.cases),
            "marked": sum(c.risk.investigate for c in result.cases),
            "false": [(c.identity.name, " + ".join(sorted({f.rule for f in c.behaviour if f.severity != "low"}))) for c in false]}


def one(seed: int) -> dict:
    sim = Simulator(seed).run()
    with tempfile.TemporaryDirectory() as tmp:
        result, _ = analyse_folder(sim.write(tmp), BASELINE_DAYS)
    return judge(result, sim)


def evaluate(seeds: range, workers: int = 4) -> list[dict]:
    if workers < 2:
        return [one(s) for s in seeds]
    with ProcessPoolExecutor(workers) as pool:
        return list(pool.map(one, seeds, chunksize=2))


def to_markdown(runs: list[dict], seeds: str) -> str:
    rows: dict[str, list[dict]] = {}
    for r in runs:
        for sid, a in r["attacks"].items():
            rows.setdefault(sid, []).append(a)
    every = [a for v in rows.values() for a in v]
    found, marked = sum(a["found"] for a in every), sum(r["marked"] for r in runs)
    false = [f for r in runs for f in r["false"]]
    days = len(runs) * (DAYS - BASELINE_DAYS)
    out = [f"Seeds {seeds}: {len(runs)} simulated tenants, {sum(r['events'] for r in runs):,} events, {len(every)} attacks, "
           f"about {round(sum(r['identities'] for r in runs) / len(runs))} machine identities each.", "",
           "| Attack | Found | Weak signal only | Median time to first finding | Median risk rank |", "|---|---:|---:|---:|---:|"]
    for sid in sorted(rows):
        v = rows[sid]
        mins = [a["minutes"] for a in v if a["minutes"] is not None]
        out.append(f"| {v[0]['title']} | {sum(a['found'] for a in v)}/{len(v)} | {sum(a['hint'] for a in v)} | "
                   f"{f'{median(mins):.0f} min' if mins else 'n/a'} | {median(a['rank'] for a in v):.0f} |")
    out += [f"| **All** | **{found}/{len(every)} ({found / len(every):.0%})** | {sum(a['hint'] for a in every)} | | |", "",
            f"- {marked} identities were marked for investigation and {marked - len(false)} of them were really attacked "
            f"({(marked - len(false)) / max(1, marked):.0%}).",
            f"- {len(false)} false alarms in {days:,} days, about one every {days / max(1, len(false)):.0f} days.",
            f"- An attacked identity is in the top 8 by risk score {sum(a['rank'] <= 8 for a in every) / len(every):.0%} of the time. "
            f"Sorting by permission level alone gets {sum(a['permission_rank'] <= 8 for a in every) / len(every):.0%}."]
    if false:
        out += ["", "False alarms:", ""] + [f"- {name} ({why}): {n}" for (name, why), n in Counter(false).most_common()]
    return "\n".join(out) + "\n"


def main(first: int, count: int, out: Path | None = None, workers: int = 4) -> None:
    text = to_markdown(evaluate(range(first, first + count), workers), f"{first} to {first + count - 1}")
    if out:
        out.write_text("# Evaluation results\n\n" + text, encoding="utf-8")
    print(text)
