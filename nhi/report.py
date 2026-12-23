"""HTML pages: an overview of every machine identity, and one investigation page for each.

Names, resources and user agents come from logs and can be chosen by an attacker, so every value is escaped and the
pages load nothing and run no scripts.
"""
from __future__ import annotations

import json
import re
from html import escape
from pathlib import Path
from textwrap import shorten

from .engine import Result
from .explain import describe

CSS = """
:root{color-scheme:light;--page:#f7f6f3;--surface:#fff;--ink:#191919;--soft:#5f5f5f;--line:#e2e0da;--bar:#257de0;--track:#cce3fd;
--link:#1757ac;--critical:#b32a2b;--high:#b8501c;--medium:#7d5a00;--low:#5f5f5f;--code:#f1efea}
@media (prefers-color-scheme:dark){:root{color-scheme:dark;--page:#121212;--surface:#191919;--ink:#efefef;--soft:#a6a6a6;--line:#333;
--bar:#338ced;--track:#16355c;--link:#84b9f3;--critical:#f08586;--high:#f3a27c;--medium:#e6b53c;--low:#a6a6a6;--code:#232323}}
*{box-sizing:border-box}body{margin:0;background:var(--page);color:var(--ink);font:15px/1.55 system-ui,"Segoe UI",sans-serif}
main{max-width:1080px;margin:0 auto;padding:36px 24px 56px}a{color:var(--link)}h1{font-size:27px;line-height:1.25;margin:0 0 4px}
h2{font-size:18px;margin:38px 0 10px}p{margin:0 0 12px;max-width:74ch}.soft{color:var(--soft)}.small{font-size:13px}
.panel{background:var(--surface);border:1px solid var(--line);border-radius:6px;padding:6px 20px}.scroll{overflow-x:auto}
table{border-collapse:collapse;width:100%}th{text-align:left;font-size:13px;font-weight:600;color:var(--soft);white-space:nowrap}
th,td{padding:9px 16px 9px 0;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums}.nowrap{white-space:nowrap}
.sev{font-weight:650;white-space:nowrap}.critical{color:var(--critical)}.high{color:var(--high)}.medium{color:var(--medium)}.low{color:var(--low)}
.meter{display:block;width:150px;height:8px;border-radius:4px;background:var(--track);overflow:hidden;margin-top:7px}
.meter i{display:block;height:100%;background:var(--bar);border-radius:0 4px 4px 0}.overview .meter{width:90px}
.head{display:flex;justify-content:space-between;gap:24px;align-items:flex-start;border-bottom:2px solid var(--ink);padding-bottom:16px;margin-bottom:22px}
.score{text-align:right;white-space:nowrap}.score b{font-size:40px;line-height:1;font-weight:650}
code,pre{font:12.5px/1.5 ui-monospace,Consolas,monospace;overflow-wrap:anywhere}pre{background:var(--code);padding:12px 14px;border-radius:4px;white-space:pre-wrap;margin:6px 0 0}
ol{padding-left:22px;margin:12px 0}ol li{margin-bottom:12px}ul{margin:0;padding-left:18px}summary{cursor:pointer;color:var(--link);padding:10px 0}
.counts{display:flex;flex-wrap:wrap;gap:8px 44px;margin:22px 0 4px}.counts b{display:block;font-size:26px;font-weight:650;line-height:1.2}
@media (max-width:640px){.head{flex-direction:column}.score{text-align:left}}
"""


def e(value) -> str:
    return escape(str(value))


def page(title: str, body: str) -> str:
    return ('<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
            f"<title>{e(title)}</title><style>{CSS}</style></head><body><main>{body}</main></body></html>")


def meter(value: int, label: str) -> str:
    return f'<span class="meter" role="img" aria-label="{e(label)}: {value} of 100" title="{e(label)}: {value} of 100"><i style="width:{value}%"></i></span>'


def sev(word: str) -> str:
    return f'<span class="sev {e(word)}">{e(word)}</span>'


def slug(d: dict) -> str:
    """File name for a report. The provider is included because both clouds can have an identity with the same name."""
    return d["provider"] + "-" + (re.sub(r"[^a-z0-9]+", "-", d["name"].lower()).strip("-") or "identity")


def saving(factor: dict) -> str:
    return f"&minus;{factor['saves']} points" if factor["saves"] > 0 else "no change"


def identity_page(d: dict, back: str = "") -> str:
    factors = "".join(
        f'<tr><td class="nowrap"><b>{e(f["name"])}</b>{meter(f["value"], f["name"])}</td><td class="num">{f["value"]}</td>'
        f'<td>{"<br>".join(e(x) for x in f["reasons"])}</td><td class="num nowrap">{saving(f)}</td></tr>' for f in d["factors"])

    def rows(findings: list[dict]) -> str:
        out = []
        for f in findings:
            links = " ".join(f'<a href="https://attack.mitre.org/techniques/{t.replace(".", "/")}/">{t}</a>' for t in f["techniques"])
            innocent = f'<div class="soft small">Could be harmless: {e(f["innocent"][:1].lower() + f["innocent"][1:])}</div>' if f["innocent"] else ""
            when = "" if f["posture"] else f'<td class="nowrap">{e(f["clock"])}</td>'
            out.append(f'<tr>{when}<td>{sev(f["severity"])}</td><td><b>{e(f["title"])}</b><br>{e(f["summary"])}'
                       f'<div class="soft small">{e(f["danger"])}</div>{innocent}</td><td class="small nowrap">{links}</td></tr>')
        return "".join(out)

    happened, weak = [f for f in d["findings"] if not f["posture"]], [f for f in d["findings"] if f["posture"]]
    body = [f'<p class="small"><a href="{e(back)}">All identities</a></p>' if back else "",
            f'<div class="head"><div><h1>{e(d["name"])}</h1><div class="soft">{e(d["kind"])}, {"AWS" if d["provider"] == "aws" else "Entra ID"}. '
            f'{"<b class=critical>Needs investigation</b>" if d["investigate"] else "No sign of an attack"}</div></div>'
            f'<div class="score"><b>{d["score"]}</b> <span class="soft">of 100</span><br>{sev(d["level"])} risk</div></div>',
            "".join(f"<p>{e(x)}</p>" for x in d["why"]),
            '<h2>Where the score comes from</h2><div class="panel scroll"><table><tr><th>Factor</th><th class="num">0 to 100</th><th>Why</th>'
            f'<th class="num">If fixed</th></tr>{factors}</table></div>']
    if happened:
        body.append('<h2>What happened</h2><div class="panel scroll"><table><tr><th>Time (UTC)</th><th>Severity</th><th>Finding</th><th>ATT&amp;CK</th></tr>'
                    f'{rows(happened)}</table></div>')
    if d["steps"]:
        body.append("<h2>What to do</h2><ol>" + "".join(
            f'<li>{e(s["what"])}{"<pre>" + e(s["command"]) + "</pre>" if s["command"] else ""}</li>' for s in d["steps"]) + "</ol>")
    if weak:
        body.append(f'<h2>Weak spots in how it is set up</h2><div class="panel scroll"><table>{rows(weak)}</table></div>')
    a = d["access"]
    creds = "<br>".join(f'{e(c["kind"])} <code>{e(c["id"])}</code>, created {e(c["created"])}, expires {e(c["expires"])}{"" if c["active"] else " (inactive)"}'
                        for c in d["credentials"]) or "No long-lived credential on record"
    facts = [("Identifier", f"<code>{e(d['id'])}</code>"), ("Owner", e(d["owner"] or "Not recorded")), ("Created", e(d["created"])),
             ("Last seen", e(d["last_seen"])), ("Credentials", creds), ("Permissions", e(", ".join(a["granted"]) or "None found")),
             ("Never used", e(", ".join(a["unused"]) or "Nothing")), ("Sensitive data it can open", e(", ".join(a["sensitive"]) or "None"))]
    body.append('<h2>About this identity</h2><div class="panel scroll"><table>'
                + "".join(f'<tr><th>{k}</th><td>{v}</td></tr>' for k, v in facts) + "</table></div>")
    if d["policy"]:
        body.append("<h2>A smaller policy to start from</h2><p>This allows only what it did in these logs before anything suspicious happened. "
                    "Jobs that run once a quarter won't be in it, so check with the owner before using it.</p>"
                    f'<details><summary>Show the policy</summary><pre>{e(json.dumps(d["policy"], indent=2))}</pre></details>')
    if d["evidence"]:
        more = f" (first {len(d['evidence'])} of {d['evidence_total']})" if d["evidence_total"] > len(d["evidence"]) else ""
        body.append(f'<h2>Evidence</h2><details><summary>Show the log records behind these findings{more}</summary><div class="scroll"><table>'
                    "<tr><th>Time (UTC)</th><th>Who</th><th>Action</th><th>Result</th><th>Resource</th><th>From</th><th>Tool</th></tr>" + "".join(
                        f'<tr class="small"><td class="nowrap">{e(x["clock"])}</td><td>{e(x["actor"])}</td><td><code>{e(x["action"])}</code></td>'
                        f'<td>{e(x["outcome"])}</td><td><code>{e(x["resource"][-90:])}</code></td><td>{e(x["from"])}</td><td>{e(x["agent"])}</td></tr>'
                        for x in d["evidence"]) + "</table></div></details>")
    return page(f"{d['name']}: risk {d['score']}", "".join(body))


def overview_page(items: list[dict], meta: dict, link) -> str:
    """`link` turns an identity into the address of its page, which differs between files on disk and the web app."""
    def table(rows: list[dict]) -> str:
        head = "".join(f"<th>{x}</th>" for x in ("Identity", "Type", "Risk", "Access", "Main reason"))
        out = []
        for d in rows:
            strongest = next((f for f in sorted(d["findings"], key=lambda f: ("critical", "high", "medium", "low").index(f["severity"]))
                              if f["posture"] != d["investigate"]), None)
            reason = f'{e(strongest["title"])}<div class="soft small">{e(shorten(strongest["summary"], 170, placeholder=" ..."))}</div>' if strongest else '<span class="soft">Nothing found</span>'
            out.append(f'<tr><td class="nowrap"><a href="{e(link(d))}">{e(d["name"][:60])}</a></td><td>{e(d["kind"])}</td><td class="nowrap"><b>{d["score"]}</b> '
                       f'{sev(d["level"])}{meter(d["score"], "Risk")}</td><td>{e(d["access"]["label"])}</td><td>{reason}</td></tr>')
        return f'<div class="panel scroll overview"><table><tr>{head}</tr>{"".join(out)}</table></div>'

    urgent, rest = [d for d in items if d["investigate"]], [d for d in items if not d["investigate"]]
    kinds: dict[str, int] = {}
    for d in items:
        kinds[d["kind"]] = kinds.get(d["kind"], 0) + 1
    counts = "".join(f"<div><b>{n:,}</b>{k}</div>" for n, k in (
        (len(items), "machine identities"), (len(urgent), "need investigation"),
        (sum(d["access"]["level"] >= 85 for d in items), "are or can become admin"),
        (sum(any(f["rule"] == "NHI-P06" for f in d["findings"]) for d in items), "have no owner"), (meta.get("events", 0), "log events read")))
    body = [f'<h1>{e(meta.get("title", "Machine identities"))}</h1><p class="soft">{e(meta.get("period", ""))}</p><div class="counts">{counts}</div>']
    if not items:
        body.append("<p>No identities yet. Load some exports first.</p>")
    if urgent:
        body.append(f"<h2>Investigate these first</h2><p>Something happened that doesn't fit how they normally work.</p>{table(urgent)}")
    if rest:
        body.append(f"<h2>Everything else, riskiest first</h2><p>No sign of an attack. A high score here means it would be a good target.</p>{table(rest)}")
    if kinds:
        body.append('<h2>What was found</h2><p class="soft">' + e(", ".join(f"{k}: {n}" for k, n in sorted(kinds.items(), key=lambda x: -x[1]))) + "</p>")
    return page(meta.get("title", "Machine identities"), "".join(body))


def period(r: Result) -> str:
    if not r.first or not r.last or not r.start:
        return ""
    show = lambda t: f"{t.day} {t:%b %Y}"
    return f"Logs from {show(r.first)} to {show(r.last)}. Behaviour is judged from {show(r.start)}; everything before that is used to learn what's normal."


def write_site(r: Result, folder: Path | str, title: str = "Machine identities") -> list[dict]:
    folder = Path(folder)
    (folder / "identities").mkdir(parents=True, exist_ok=True)
    items, used = [describe(c, r) for c in r.cases], {}
    for d in items:
        base = slug(d)
        used[base] = used.get(base, 0) + 1
        d["file"] = base if used[base] == 1 else f"{base}-{used[base]}"
        (folder / "identities" / f"{d['file']}.html").write_text(identity_page(d, "../index.html"), encoding="utf-8")
    meta = {"title": title, "period": period(r), "events": r.total_events}
    (folder / "index.html").write_text(overview_page(items, meta, lambda d: f"identities/{d['file']}.html"), encoding="utf-8")
    return items
