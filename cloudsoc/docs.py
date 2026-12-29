"""Files written from the rules: the page that explains them, and what the Azure templates read."""
from __future__ import annotations

import json
from collections import defaultdict

from . import recorded, rules
from .company import Company
from .lab import Result

GROUPS = {
    "identity": ("Accounts and applications", "Entra ID: who signs in, from where, and who receives new rights."),
    "azure": ("Azure resources", "What is created, changed or deleted in the subscription."),
    "data": ("Data", "Secrets of the vault and files of the storage."),
    "mail": ("Emails", "Microsoft 365: what an attacker does after entering a mailbox."),
    "linked": ("From the office to the cloud", "One attack seen in two places. These rules need the phishing list of [Phishing-Analyzer](https://github.com/Yassinewex/Phishing-Analyzer)."),
    "local": ("Windows servers of the company", "The rules of [Detection-Lab](https://github.com/Yassinewex/Detection-Lab), translated to KQL. "
              "Each one is tested there with a real attack on Windows Server 2022 and 2025."),
}


def link(technique: str) -> str:
    return f"[{technique}](https://attack.mitre.org/techniques/{technique.replace('.', '/')}/)"


def page(all_rules: list[rules.Rule]) -> str:
    tests = defaultdict(list)
    for s in Company().attacks():
        for r in s.rules:
            tests[r].append(s.title)
    for title, wanted in recorded.RECORDINGS.values():
        for r in wanted.split():
            tests[r].append(f"{title} (real recording)")
    out = ["# All the rules", "", "This page is written by `python -m cloudsoc build`. Each rule is a file in [`rules`](../rules), with its KQL query.", ""]
    out += [f"- [{title}](#{title.lower().replace(' ', '-')}): {sum(r.folder == g for r in all_rules)} rules" for g, (title, _) in GROUPS.items()]
    for group, (title, text) in GROUPS.items():
        chosen = sorted((r for r in all_rules if r.folder == group), key=lambda r: (-rules.SEVERITIES.index(r.severity), r.name))
        out += ["", f"## {title}", "", text, ""]
        if group == "local":
            out += ["| Rule | Level | ATT&CK |", "|---|---|---|"]
            out += [f"| [{r.name.removeprefix('Windows: ')}](../rules/local/{r.key}.yaml) | {r.severity} | {' '.join(map(link, r.relevantTechniques))} |" for r in chosen]
            continue
        for r in chosen:
            out += [f"### {r.name}", "", f"**{r.severity}** · {' '.join(map(link, r.relevantTechniques))} · reads {', '.join(f'`{t}`' for t in r.tables)} · "
                    f"[query](../rules/{group}/{r.key}.yaml)", "", r.description, "", f"**What to do.** {r.response}", ""]
            if tests[r.key]:
                out += [f"**Tested with.** {'; '.join(tests[r.key])}.", ""]
    return "\n".join(out).rstrip() + "\n"


def events(all_rules: list[rules.Rule]) -> list[str]:
    """The Windows events to collect: only those that a rule reads."""
    import re
    wanted = defaultdict(set)
    for r in all_rules:
        for channel, ids in re.findall(r'EventLog == "([^"]+)" and EventID (?:in \(([^)]*)\)|== \d+)', r.query):
            wanted[channel] |= {int(n) for n in re.findall(r"\d+", ids)}
        for channel, number in re.findall(r'EventLog == "([^"]+)" and EventID == (\d+)', r.query):
            wanted[channel].add(int(number))
    out = []
    for channel in sorted(wanted):
        ids = sorted(wanted[channel])
        for i in range(0, len(ids), 20):                       # the agent accepts 20 conditions in one expression
            out.append(f"{channel}!*[System[({' or '.join(f'EventID={n}' for n in ids[i:i + 20])})]]")
    return out


def write(all_rules: list[rules.Rule], check: bool = False) -> list[str]:
    """Returns the files that were out of date."""
    wanted = {
        rules.ROOT / "docs" / "DETECTIONS.md": page(all_rules),
        rules.INFRA / "rules.json": json.dumps(rules.for_azure(all_rules), indent=1, ensure_ascii=False) + "\n",
        rules.INFRA / "events.json": json.dumps(events(all_rules), indent=2) + "\n",
    }
    changed = [p for p, text in wanted.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    for p in changed if not check else []:
        p.write_text(wanted[p], encoding="utf-8", newline="\n")
    return [p.name for p in changed]


def results(found: list[Result]) -> list[dict]:
    return [{"title": r.title, "file": r.id, "detected": r.any, "rules": sorted({a.rule.key for a in r.alerts})} for r in found]
