"""Translate the Sigma rules of Detection-Lab into rules for Microsoft Sentinel.

The rules in rules/local are written by this file: python -m cloudsoc translate <folder of Detection-Lab>
They read the Windows events that the Azure agent sends to the table Event, where the fields are inside a text in XML.
"""
from __future__ import annotations

import re
from pathlib import Path

from sigma.collection import SigmaCollection
from sigma.conditions import ConditionAND, ConditionFieldEqualsValueExpression, ConditionNOT, ConditionOR
from sigma.correlations import SigmaCorrelationRule
from sigma.types import SigmaExists, SigmaNull, SigmaNumber, SigmaRegularExpression, SigmaString, SpecialChars

SYSMON, POWERSHELL = "Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational"
CATEGORIES = {
    "process_creation": (SYSMON, [1]), "network_connection": (SYSMON, [3]), "image_load": (SYSMON, [7]), "create_remote_thread": (SYSMON, [8]),
    "raw_access_thread": (SYSMON, [9]), "process_access": (SYSMON, [10]), "file_event": (SYSMON, [11]), "registry_add": (SYSMON, [12]),
    "registry_set": (SYSMON, [13]), "wmi_event": (SYSMON, [19, 20, 21]), "dns_query": (SYSMON, [22]), "ps_script": (POWERSHELL, [4104])}
SERVICES = {"security": "Security", "system": "System", "sysmon": SYSMON, "powershell": POWERSHELL}
COLUMNS = {"EventID": "EventID", "Provider_Name": "Source", "Computer": "Computer", "Channel": "EventLog"}
SEVERITY = {"informational": "Informational", "low": "Low", "medium": "Medium", "high": "High", "critical": "High"}
# Sigma follows the last version of ATT&CK, Sentinel still uses the names from before the split of "Defense Evasion"
TACTICS = {"stealth": "DefenseEvasion", "defense-impairment": "DefenseEvasion"}
TECHNIQUES = {"T1685": "T1562", "T1685.005": "T1070.001"}
PEOPLE = ("TargetUserName", "User", "SubjectUserName")


class Unsupported(Exception):
    """The rule uses a part of Sigma that is not translated here."""


def text(value: str) -> str:
    return '@"' + value.replace('"', '""') + '"'


def _compare(name: str, value) -> str:
    column = COLUMNS.get(name, name)
    if isinstance(value, SigmaExists):
        return f"isnotempty({column})" if value else f"isempty({column})"
    if isinstance(value, SigmaNull):
        return f'{column} in ("", "-")'
    if isinstance(value, SigmaNumber):
        return f"{column} == {value.number}" if column == "EventID" else f'{column} == "{value.number}"'
    if isinstance(value, SigmaRegularExpression):
        flags = "(?i)" if any(f.name == "IGNORECASE" for f in value.flags) else ""
        return f"{column} matches regex {text(flags + str(value.regexp))}"
    if isinstance(value, SigmaString):
        parts, star = list(value.s), SpecialChars.WILDCARD_MULTI
        start, end = bool(parts) and parts[0] == star, bool(parts) and parts[-1] == star
        inside = parts[start:len(parts) - end]
        if len(inside) == 1 and isinstance(inside[0], str):
            return f"{column} {'contains' if start and end else 'endswith' if start else 'startswith' if end else '=~'} {text(inside[0])}"
        if not inside:
            return f'{column} == ""' if not parts else f"isnotempty({column})"
        pattern = "".join(re.escape(p) if isinstance(p, str) else ".*" if p == star else "." for p in inside)
        return f"{column} matches regex {text('(?is)' + ('' if start else '^') + pattern + ('' if end else '$'))}"
    raise Unsupported(type(value).__name__)


def condition(c, fields: set[str], inside: bool = False) -> str:
    if isinstance(c, ConditionFieldEqualsValueExpression):
        fields.add(c.field)
        return _compare(c.field, c.value)
    if isinstance(c, ConditionNOT):
        return f"not({condition(c.args[0], fields)})"
    if isinstance(c, ConditionAND | ConditionOR):
        joined = (" and " if isinstance(c, ConditionAND) else " or ").join(condition(a, fields, True) for a in c.args)
        return f"({joined})" if inside else joined
    raise Unsupported(type(c).__name__)


def _source(rule) -> tuple[str, list[int]]:
    s = rule.logsource
    if s.category in CATEGORIES:
        return CATEGORIES[s.category]
    if s.service in SERVICES:
        found = re.findall(r"EventID': (\[[^\]]*\]|\d+)", str({k: v for k, v in rule.detection.to_dict().items()}))
        return SERVICES[s.service], sorted({int(n) for f in found for n in re.findall(r"\d+", f)})
    raise Unsupported(str(s))


def search(rule, more: tuple[str, ...] = ()) -> tuple[str, set[str]]:
    """The events that the rule describes."""
    channel, ids = _source(rule)
    fields: set[str] = set()
    where = " or ".join(condition(c.parsed, fields) for c in rule.detection.parsed_condition)
    wanted = [f for f in sorted(fields | set(more)) if f not in COLUMNS]
    lines = ["Event", f'| where EventLog == "{channel}"' + (f" and EventID in ({', '.join(map(str, ids))})" if ids else "")]
    for f in wanted:
        lines.append(f"""| extend {f} = extract(@'<Data Name="{f}">([^<]*)</Data>', 1, EventData)""")
        lines.append(f'| extend {f} = replace_string(replace_string(replace_string({f}, "&lt;", "<"), "&gt;", ">"), "&amp;", "&")')
    return "\n".join([*lines, f"| where {where}"]), set(wanted)


def _person(have: set[str]) -> str:
    names = [p for p in PEOPLE if p in have]
    return f'coalesce({", ".join(names)}, "")' if len(names) > 1 else names[0]


def query(rule) -> str:
    if not isinstance(rule, SigmaCorrelationRule):
        proof = [f for f in ("CommandLine", "TargetObject", "ScriptBlockText", "ImagePath", "ObjectName", "TaskName", "ServiceName") if _reads(rule, f)]
        people = PEOPLE if _source(rule)[0] == "Security" else ("User",)
        body, have = search(rule, people)
        shown = f"substring({proof[0]}, 0, 500)" if proof else '""'
        return (f"{body}\n| summarize TimeGenerated = min(TimeGenerated), Events = count(), Proof = take_any({shown}), User = take_any({_person(have & set(people))}) "
                "by Host = Computer, bin(TimeGenerated, 5m)\n| project TimeGenerated, Host, User, Events, Proof")
    needed = rule.condition.count + (rule.condition.op.name == "GT")
    groups, minutes = list(rule.group_by or []), rule.timespan.seconds // 60
    by = ", ".join(groups)
    if rule.type.name.lower() == "event_count":
        body, _ = search(rule.rules[0].rule, tuple(groups))
        same = " and ".join(f"prev({g}, {needed - 1}) =~ {g}" for g in groups)
        return (f"{body}\n| extend {', '.join(f'{g} = tolower({g})' for g in groups)}\n| sort by {', '.join(f'{g} asc' for g in groups)}, TimeGenerated asc\n"
                f"| where {same} and TimeGenerated - prev(TimeGenerated, {needed - 1}) <= {minutes}m\n"
                f"| summarize TimeGenerated = min(TimeGenerated), Host = take_any(Computer) by User = {by}, Period = bin(TimeGenerated, 1h)\n| project TimeGenerated, Host, User")
    if rule.type.name.lower() == "value_count":
        value = rule.condition.fieldref
        value = value[0] if isinstance(value, list) else value
        body, _ = search(rule.rules[0].rule, (*groups, value))
        step = max(minutes * 60 // 6, 1)
        shown = "User" if groups == ["User"] else "User = \"\""
        address = ", IP = " + by if groups == ["IpAddress"] else ""
        return (f"{body}\n// Windows of {minutes} minutes that start every {step} seconds\n"
                f"| mv-expand Window = range(bin(TimeGenerated, {step}s) - {step * 5}s, bin(TimeGenerated, {step}s), {step}s) to typeof(datetime)\n"
                f"| summarize Different = dcount(tolower({value})), Values = make_set({value}, 20), StartTime = min(TimeGenerated), Host = take_any(Computer) by {by}, Window\n"
                f"| where Different >= {needed}\n| summarize arg_max(Different, StartTime, Host, Values) by {by}, Period = bin(StartTime, 1h)\n"
                f"| project TimeGenerated = StartTime, Host, {shown}{address}, Different, Values")
    raise Unsupported(rule.type.name)


def _reads(rule, name: str) -> bool:
    fields: set[str] = set()
    for c in rule.detection.parsed_condition:
        condition(c.parsed, fields)
    return name in fields


def _yaml(rule) -> str:
    import yaml
    tags = [t.name for t in rule.tags if t.namespace == "attack"]
    techniques = [TECHNIQUES.get(t.upper(), t.upper()) for t in tags if re.fullmatch(r"t\d{4}(\.\d{3})?", t)]
    tactics = ["".join(w.title() for w in TACTICS.get(t, t).split("-")) if t not in TACTICS else TACTICS[t] for t in tags if not re.match(r"[tgs]\d{4}", t)]
    text_of_query = query(rule)
    head = {
        "id": str(rule.id), "name": f"Windows: {rule.title[:1].lower()}{rule.title[1:]}", "version": "1.0.0", "kind": "Scheduled", "status": "Available",
        "severity": SEVERITY[rule.level.name.lower()], "description": rule.description, "response": rule.custom_attributes["response"],
        "requiredDataConnectors": [{"connectorId": "WindowsEventsAMA", "dataTypes": ["Event"]}], "queryFrequency": "1h", "queryPeriod": "1h",
        "triggerOperator": "gt", "triggerThreshold": 0, "tactics": list(dict.fromkeys(tactics)), "relevantTechniques": list(dict.fromkeys(techniques))}
    entities = [("Host", "HostName", "Host"), ("Account", "FullName", "User")]
    if ", IP = " in text_of_query:
        entities.append(("IP", "Address", "IP"))
    tail = {"entityMappings": [{"entityType": e, "fieldMappings": [{"identifier": i, "columnName": c}]} for e, i, c in entities]}
    options = {"sort_keys": False, "allow_unicode": True, "width": 10000}
    return ("# Written by cloudsoc/sigma.py from the rule of the same name in https://github.com/Yassinewex/Detection-Lab\n" + yaml.safe_dump(head, **options)
            + "query: |\n" + "".join(f"  {line}\n" for line in text_of_query.split("\n")) + yaml.safe_dump(tail, **options))


def translate(source: Path, target: Path) -> list[str]:
    collection = SigmaCollection.merge([SigmaCollection.from_yaml(f.read_text(encoding="utf-8")) for f in sorted(source.rglob("*.yml"))])
    collection.resolve_rule_references()
    counted = {id(ref.rule) for r in collection.rules if isinstance(r, SigmaCorrelationRule) and not r.generate for ref in r.rules}
    target.mkdir(parents=True, exist_ok=True)
    for old in target.glob("*.yaml"):
        old.unlink()
    written = []
    for rule in collection.rules:
        if id(rule) in counted:
            continue
        (target / f"{rule.name}.yaml").write_text(_yaml(rule), encoding="utf-8", newline="\n")
        written.append(rule.name)
    return written
