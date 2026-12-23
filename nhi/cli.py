"""Command line.

    nhi simulate logs/                 write two months of made-up AWS and Entra exports
    nhi analyse logs/ -o report/       score every machine identity and write the reports
    nhi serve                          run the web service
    nhi upload logs/                   send a folder of exports to the web service and analyse it
    nhi evaluate --count 20            measure accuracy on labelled simulated tenants
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def upload(folder: str, url: str, baseline_days: int) -> int:
    import os
    from urllib.error import URLError
    from urllib.parse import quote
    from urllib.request import Request, urlopen

    def post(path: str, body: bytes) -> dict:
        r = Request(url + path, body, {"Authorization": f"Bearer {os.environ.get('NHI_API_TOKEN', '')}", "Content-Type": "application/octet-stream"})
        with urlopen(r, timeout=600) as response:
            return json.load(response)

    files = sorted(p for p in Path(folder).glob("*") if p.suffix.lower() in {".json", ".jsonl", ".csv"})
    if not url.startswith(("http://", "https://")) or not files:
        print(f"error: {'no exports in ' + folder if not files else 'the address must start with http:// or https://'}", file=sys.stderr)
        return 2
    try:
        for f in files:
            print(f"  {f.name}: {post('/api/files/' + quote(f.name, safe=''), f.read_bytes())['found']}")
        r = post(f"/api/analyse?baseline_days={baseline_days}", b"")
    except URLError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(f"{r['identities']} machine identities. Needs investigation: {', '.join(r['investigate']) or 'none'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="nhi", description="Find risky and compromised machine identities in AWS and Entra ID.")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("simulate", help="write sample exports")
    s.add_argument("folder")
    s.add_argument("--seed", type=int, default=11)
    s.add_argument("--no-attacks", action="store_true")
    a = sub.add_parser("analyse", aliases=["analyze"], help="score the identities in a folder of exports")
    a.add_argument("folder")
    a.add_argument("-o", "--output", default="report", help="folder for the HTML reports (default: report)")
    a.add_argument("--json", help="also write everything as JSON")
    a.add_argument("--baseline-days", type=int, default=30, help="days used only for learning (default 30)")
    a.add_argument("--networks", help="CSV with your own networks")
    a.add_argument("--sensitive", help="JSON with your sensitive resources")
    a.add_argument("--title", default="Machine identities")
    v = sub.add_parser("serve", help="run the web service")
    v.add_argument("--host", default="127.0.0.1")
    v.add_argument("--port", type=int, default=8000)
    u = sub.add_parser("upload", help="send exports to a running web service (token from NHI_API_TOKEN)")
    u.add_argument("folder")
    u.add_argument("--url", default="http://127.0.0.1:8000")
    u.add_argument("--baseline-days", type=int, default=30)
    e = sub.add_parser("evaluate", help="measure accuracy on simulated tenants")
    e.add_argument("--seeds", type=int, default=1001, help="first seed")
    e.add_argument("--count", type=int, default=20)
    e.add_argument("--workers", type=int, default=4)
    e.add_argument("--out", help="write the results as Markdown")
    args = p.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")             # names in logs can hold characters the console can't show

    if args.cmd == "simulate":
        from .simulate import Simulator
        sim = Simulator(args.seed, attacks=not args.no_attacks).run()
        sim.write(args.folder)
        print(f"Sample exports written to {args.folder}. The attacks in them:")
        print(json.dumps(sim.scenarios, indent=2))
        return 0
    if args.cmd == "evaluate":
        from .evaluate import main as run
        run(args.seeds, args.count, Path(args.out) if args.out else None, args.workers)
        return 0
    if args.cmd == "upload":
        return upload(args.folder, args.url.rstrip("/"), args.baseline_days)
    if args.cmd == "serve":
        try:
            import uvicorn

            from .api import create_app
        except ImportError:
            print('error: the web service needs extra packages: pip install ".[server]"', file=sys.stderr)
            return 2
        try:
            app = create_app()
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        uvicorn.run(app, host=args.host, port=args.port)
        return 0

    from .engine import analyse_folder
    from .report import write_site
    try:
        result, inv = analyse_folder(args.folder, args.baseline_days, args.networks, args.sensitive)
    except (OSError, ValueError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    for name, found in inv.files.items():
        print(f"  {name}: {found}")
    if not result.cases:
        print(f"error: no machine identities found in {args.folder}", file=sys.stderr)
        return 2
    items = write_site(result, args.output, args.title)
    if args.json:
        Path(args.json).write_text(json.dumps(items, indent=2), encoding="utf-8")
    print(f"\n{len(items)} machine identities, {result.total_events:,} events")
    if result.window_days <= args.baseline_days:
        print(f"note: the logs cover {result.window_days} days and the first {args.baseline_days} are only for learning, "
              "so behaviour was not judged", file=sys.stderr)
    for d in items:
        if d["investigate"]:
            print(f"  {d['score']:3}  {d['level']:8}  {d['name']}: {d['why'][1]}")
    print(f"\nreport: {Path(args.output) / 'index.html'}")
    return 0
