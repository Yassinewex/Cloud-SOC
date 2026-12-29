"""Command line: python -m cloudsoc <command>."""
from __future__ import annotations

import argparse
import gzip
import json
import os
import sys
from datetime import timedelta
from pathlib import Path

from . import azure, docs, lab, recorded, report, rules, soc, watchlist
from .company import DAY, Company
from .kusto import Kusto, KustoError
from .tables import from_windows

WINDOWS = rules.ROOT / "samples" / "windows.json.gz"


def _engine(args) -> Kusto:
    engine = Kusto(args.kusto)
    if not engine.ready():
        print("Starting the Kusto engine (the first time, Docker downloads about 1.2 GB)...", flush=True)
        engine.start()
    return engine


def _cloud(all_rules):
    return [r for r in all_rules if r.folder != "local"]


def _missed(day):
    return [r for _, r in day if not r.detected]


def demo(args):
    engine, all_rules, bank, sites = _engine(args), rules.load(), Company(), watchlist.read()
    ordinary, attacks = bank.ordinary(), bank.attacks()
    everything = ordinary + [row for a in attacks for row in a.rows]

    print("A day of ordinary work...", flush=True)
    lab.prepare(engine, sites)
    engine.load(ordinary)
    quiet = lab.detect(engine, _cloud(all_rules), DAY, DAY + timedelta(hours=19))
    print("The same day, with the attack...", flush=True)
    lab.prepare(engine, sites)
    engine.load(everything)
    alerts = lab.detect(engine, _cloud(all_rules), DAY, DAY + timedelta(hours=19))
    print("The Windows server of the company...\n", flush=True)
    server = [from_windows(e) for e in json.loads(gzip.decompress(WINDOWS.read_bytes()))]
    lab.prepare(engine, sites)
    engine.load(server)
    local = lab.detect(engine, [r for r in all_rules if "Event" in r.tables], *lab.spread(server))

    day = [(lab.parse(a.rows[0][1]["TimeGenerated"]), lab.scenario(a, alerts)) for a in attacks]
    for moment, r in sorted(day, key=lambda x: x[0]):
        print(f"{moment:%H:%M}  {'detected' if r.detected else 'MISSED':<9} {r.title}" + (f"  missing: {', '.join(r.missing)}" if r.missing else ""))
    print(f"\n{len(day) - len(_missed(day))} of {len(day)} steps of the attack detected")
    print(f"{len(quiet)} alerts in a day of ordinary work")
    print(f"{len({a.rule.key for a in local})} rules reacted on the Windows server")
    if args.report:
        print("Report:", report.save(args.report, day, alerts, local, len(everything) + len(server), len(quiet)))
    if args.soc:
        print(soc.send(alerts + local, args.soc, _token()), "alerts sent to", args.soc)
    return int(args.strict and bool(_missed(day) or quiet))


def ordinary(args):
    """Two weeks without any attack: every alert is a false alarm."""
    engine, rows = _engine(args), Company().ordinary()
    lab.prepare(engine, watchlist.read())
    engine.load(rows)
    first, count = (int(x) for x in args.part.split("/"))
    start, end = lab.spread(rows)
    step = (end - start) / count
    alerts = lab.detect(engine, _cloud(rules.load()), start + step * (first - 1), start + step * first)
    for a in alerts:
        print(f"{a.raised:%Y-%m-%d %H:%M}  {a.rule.severity:<7} {a.rule.name}  {a.entity('Account')} {soc.proof(a, 200)}")
    serious = [a for a in alerts if a.rule.severity in ("Medium", "High")]
    print(f"\n{len(alerts)} alert{'s' * (len(alerts) != 1)}, of which {len(serious)} medium or high (part {args.part} of two weeks, {len(rows):,} lines in all)")
    return int(bool(serious))


def from_others(args):
    results = recorded.run(_engine(args), _cloud(rules.load()))
    for r in results:
        print(f"{'detected' if r.any else 'MISSED':<9} {r.title}  ({', '.join(sorted({a.rule.key for a in r.alerts})) or 'no rule'})")
    seen = sum(r.any for r in results)
    print(f"\n{seen} of {len(results)} recorded attacks detected")
    if args.json:
        Path(args.json).write_text(json.dumps(docs.results(results), indent=1) + "\n", encoding="utf-8", newline="\n")
    return int(seen < args.minimum)


def check(args):
    all_rules = rules.load()
    found = rules.problems(all_rules) + [f"{name} is out of date: python -m cloudsoc build" for name in docs.write(all_rules, check=True)]
    if args.queries:
        engine = _engine(args)
        lab.prepare(engine)
        for r in all_rules:
            try:
                columns = {c["ColumnName"] for c in engine.query(lab.query(r, DAY) + "\n| getschema")}
                found += [f"{r.key}: no column {f['columnName']}" for e in r.entityMappings for f in e["fieldMappings"] if f["columnName"] not in columns]
            except KustoError as error:
                found.append(f"{r.key}: {error}")
    print("\n".join(found) or f"{len(all_rules)} rules: all valid")
    return int(bool(found))


def build(args):
    print("Written:", ", ".join(docs.write(rules.load())) or "nothing to change")
    return 0


def add_sites(args):
    new, total = watchlist.add([Path(f) for f in args.files])
    print(f"{new} new indicators, {total} in {watchlist.FILE.name}")
    return 0


def translate(args):
    from . import sigma
    print(len(sigma.translate(Path(args.folder) / "rules", rules.RULES / "local")), "rules translated")
    return build(args)


def _token() -> str:
    return os.environ.get("SOC_TOKEN") or sys.exit("Put your SOC token in the SOC_TOKEN environment variable.")


def sync(args):
    key = _token()
    new = azure.incidents(args.subscription, args.group, args.workspace, args.hours, azure.token(azure.MANAGEMENT))
    print(azure.sync(new, args.soc, key), "new incidents sent to", args.soc)
    return 0


def contain(args):
    steps = azure.contain(args.account, args.keep, args.apply, azure.token(azure.GRAPH) if args.apply else "")
    print("\n".join(f"{'Done' if args.apply else 'Would do'}: {s}" for s in steps))
    if not args.apply:
        print("Nothing was changed. Add --apply to do it.")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="cloudsoc", description="Detect attacks on Azure and Microsoft 365 with Microsoft Sentinel, and test it without Azure.")
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name, function, text, engine=False):
        p = commands.add_parser(name, help=text, description=text)
        p.set_defaults(run_command=function)
        if engine:
            p.add_argument("--kusto", metavar="URL", default="http://127.0.0.1:8080", help="address of the Kusto engine (started with Docker if nothing answers)")
        return p

    d = add("demo", demo, "Play the attack on a fictional company and show what the rules see", True)
    d.add_argument("--report", metavar="FILE", help="write an HTML report")
    d.add_argument("--soc", metavar="URL", help="send the alerts to the SOC platform")
    d.add_argument("--strict", action="store_true", help="fail if a step is missed or if ordinary work raises an alert")
    o = add("ordinary", ordinary, "Run the rules on two weeks of ordinary work", True)
    o.add_argument("--part", default="1/1", metavar="N/M", help="only one part of the two weeks, such as 1/2")
    r = add("recorded", from_others, "Run the rules on attacks recorded by other people on real tenants (download)", True)
    r.add_argument("--minimum", type=int, default=0, metavar="N", help="fail if fewer attacks are detected")
    r.add_argument("--json", metavar="FILE", help="save the results")
    c = add("check", check, "Check the rules", True)
    c.add_argument("--queries", action="store_true", help="also run each query in the Kusto engine")
    add("build", build, "Write again the files made from the rules")
    w = add("watchlist", add_sites, "Add the indicators of Phishing-Analyzer")
    w.add_argument("files", nargs="+")
    t = add("translate", translate, "Translate the rules of Detection-Lab again")
    t.add_argument("folder", help="folder of Detection-Lab")
    s = add("sync", sync, "Send the new incidents of Microsoft Sentinel to the SOC platform")
    s.add_argument("--subscription", required=True)
    s.add_argument("--group", default="rg-cloudsoc")
    s.add_argument("--workspace", default="log-cloudsoc")
    s.add_argument("--hours", type=int, default=24)
    s.add_argument("--soc", metavar="URL", required=True)
    k = add("contain", contain, "Block a stolen account and close its sessions")
    k.add_argument("account", help="such as name@company.com")
    k.add_argument("--keep", action="append", default=[], metavar="ACCOUNT", help="emergency account that must never be blocked")
    k.add_argument("--apply", action="store_true", help="do it (without this, only say what would be done)")
    args = parser.parse_args(argv)
    try:
        return args.run_command(args)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
