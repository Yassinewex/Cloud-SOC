"""HTML report: the day of the attack hour by hour, what each rule saw, and what to do."""
from __future__ import annotations

from datetime import UTC, datetime
from html import escape
from pathlib import Path

from .lab import Alert, Result
from .rules import SEVERITIES
from .soc import proof

CSS = """
:root{--bg:#f5f7fa;--card:#fff;--ink:#16202c;--soft:#536273;--line:#dde4ec;--ok:#12734a;--okbg:#e2f4ea;--no:#a92a2a;--nobg:#fbe6e4;
--high:#b03a1e;--medium:#8a5a00;--low:#3c5f86;--place:#0b6aa8}
@media(prefers-color-scheme:dark){:root{--bg:#0e151e;--card:#161f2b;--ink:#e8eef5;--soft:#9dadbf;--line:#28364a;--ok:#5fd39b;--okbg:#12342a;
--no:#ff9a90;--nobg:#3d1f22;--high:#ffa183;--medium:#f0c05a;--low:#93bdea;--place:#7cc4f5}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
main{max-width:1060px;margin:0 auto;padding:36px 20px 64px}h1{font-size:28px;margin:0 0 4px}h2{font-size:20px;margin:40px 0 12px}
p{margin:0;color:var(--soft)}.sum{display:flex;flex-wrap:wrap;gap:12px 44px;margin:26px 0 0;padding:20px 24px;background:var(--card);border:1px solid var(--line);border-radius:10px}
.sum b{display:block;font-size:30px;line-height:1.2;font-variant-numeric:tabular-nums}.sum span{color:var(--soft);font-size:14px}
.box{background:var(--card);border:1px solid var(--line);border-radius:10px;overflow-x:auto;margin-top:14px}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:10px 16px;border-bottom:1px solid var(--line);vertical-align:top}tr:last-child td{border-bottom:0}
th{font-size:13px;color:var(--soft);font-weight:600}td.t{color:var(--soft);font-variant-numeric:tabular-nums;white-space:nowrap}td.w{font-weight:600}
.st{white-space:nowrap;padding:2px 10px;border-radius:20px;font-size:13px;font-weight:600}.ok{color:var(--ok);background:var(--okbg)}.no{color:var(--no);background:var(--nobg)}
details{background:var(--card);border:1px solid var(--line);border-radius:10px;margin:0 0 8px}summary{cursor:pointer;padding:12px 16px;display:flex;gap:14px;align-items:baseline;flex-wrap:wrap}
summary b{flex:1 1 300px}summary span.m,.meta{color:var(--soft);font-size:14px}.in{padding:2px 16px 16px;border-top:1px solid var(--line)}.in p{margin:12px 0}
.lv{font-size:13px;font-weight:700;min-width:62px}.high{color:var(--high)}.medium{color:var(--medium)}.low,.informational{color:var(--low)}
code,pre{display:block;font:13px/1.5 Consolas,monospace;white-space:pre-wrap;word-break:break-word;background:var(--bg);padding:8px 10px;border-radius:6px;margin:6px 0;color:var(--ink)}
.in details{border:0;margin:0}.in summary{padding:0;color:var(--soft);font-size:14px}a{color:inherit}
"""
PLACES = {"identity": "Accounts", "azure": "Azure", "data": "Data", "mail": "Emails", "linked": "Office and cloud", "local": "Windows server"}


def _attack(technique: str) -> str:
    return f'<a href="https://attack.mitre.org/techniques/{technique.replace(".", "/")}/">{technique}</a>'


def _name(a: Alert) -> str:
    return a.rule.name.removeprefix("Windows: ").capitalize() if a.rule.folder == "local" else a.rule.name


def _alerts(alerts: list[Alert]) -> str:
    out = []
    for a in sorted(alerts, key=lambda a: (-SEVERITIES.index(a.rule.severity), a.raised, a.rule.name)):
        who = " · ".join(v for v in (a.entity("Account"), a.entity("IP"), a.entity("Host")) if v)
        out.append(f"<details><summary><span class='lv {a.rule.severity.lower()}'>{a.rule.severity.replace('Informational', 'Info')}</span><b>{escape(_name(a))}</b>"
                   f"<span class=m>{escape(who)}</span></summary><div class=in><p>{escape(a.rule.description)}</p><code>{escape(proof(a))}</code>"
                   f"<p><b>What to do.</b> {escape(a.rule.response)}</p><p class=meta>{PLACES[a.rule.folder]} · {' '.join(map(_attack, a.rule.relevantTechniques))}</p>"
                   f"<details><summary>KQL query</summary><pre>{escape(a.rule.query)}</pre></details></div></details>")
    return "".join(out)


def _day(results: list[tuple[datetime, Result]]) -> str:
    rows = ""
    for moment, r in sorted(results, key=lambda x: x[0]):
        names = "<br>".join(sorted({escape(_name(a)) for a in r.alerts})) or "None"
        state = ("ok", "Detected") if r.detected else ("no", "Missed")
        rows += (f"<tr><td class=t>{moment:%H:%M}</td><td class=w>{escape(r.title)}</td><td><span class='st {state[0]}'>{state[1]}</span></td><td>{names}</td></tr>")
    return f"<div class=box><table><tr><th>Time</th><th>What the attacker did</th><th>Result</th><th>Rules that reacted</th></tr>{rows}</table></div>"


def build(day: list[tuple[datetime, Result]], alerts: list[Alert], local: list[Alert], lines: int, quiet: int) -> str:
    seen = sum(r.detected for _, r in day)
    tiles = [(f"{seen} of {len(day)}", "steps of the attack detected"), (quiet, "alerts in a day of ordinary work"), (len(alerts) + len(local), "alerts in total"),
             (f"{lines:,}", "log lines read")]
    return (
        f"<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Cloud-SOC report</title><style>{CSS}</style>"
        f"<main><h1>Cloud-SOC report</h1><p>Rules of Microsoft Sentinel, run in a real Kusto engine · {datetime.now(UTC):%d %B %Y, %H:%M} UTC</p><div class=sum>"
        + "".join(f"<div><b>{v}</b><span>{t}</span></div>" for v, t in tiles)
        + "</div><h2>The day of the attack</h2><p>NorthBank is a fictional company. One employee opens a phishing link at 8:21. This is the rest of the day, in UTC.</p>" + _day(day)
        + f"<h2>Alerts in the cloud</h2>{_alerts(alerts)}<h2>Alerts on the Windows server</h2>"
        "<p>These events were recorded on a real Windows Server by Detection-Lab.</p><br>" + _alerts(local) + "</main></html>")


def save(path: str | Path, *args) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(build(*args), encoding="utf-8")
    return path
