"""Read the rules, check them, and prepare them for Azure."""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

import yaml

from .tables import TABLES

ROOT = Path(__file__).resolve().parent.parent
RULES, INFRA = ROOT / "rules", ROOT / "infra"
SEVERITIES = ("Informational", "Low", "Medium", "High")
TACTICS = {
    "InitialAccess": "Getting in", "Execution": "Running code", "Persistence": "Staying in", "PrivilegeEscalation": "Getting more rights",
    "DefenseEvasion": "Hiding, and switching off the defences", "CredentialAccess": "Stealing passwords and tokens", "Discovery": "Looking around",
    "LateralMovement": "Moving to other machines", "Collection": "Gathering data", "Exfiltration": "Taking data out", "Impact": "Doing damage",
    "CommandAndControl": "Talking to the outside"}
IDENTIFIERS = {"Account": {"FullName", "AadUserId"}, "IP": {"Address"}, "Host": {"HostName"}, "AzureResource": {"ResourceId"}, "CloudApplication": {"Name"}, "DNS": {"DomainName"}}
UNITS = {"m": "minutes", "h": "hours", "d": "days"}


@dataclass
class Rule:
    key: str
    folder: str
    data: dict

    def __getattr__(self, name):
        try:
            return self.data[name]
        except KeyError:
            raise AttributeError(name) from None

    @property
    def tables(self) -> list[str]:
        return [t for c in self.data["requiredDataConnectors"] for t in c["dataTypes"]]

    @property
    def frequency(self) -> timedelta:
        return duration(self.data["queryFrequency"])

    @property
    def period(self) -> timedelta:
        return duration(self.data["queryPeriod"])


def duration(text: str) -> timedelta:
    m = re.fullmatch(r"(\d+)([mhd])", text)
    if not m:
        raise ValueError(f"{text} is not a duration")
    return timedelta(**{UNITS[m[2]]: int(m[1])})


def iso(text: str) -> str:
    return f"P{text[:-1]}D" if text.endswith("d") else f"PT{text.upper()}"


def load(folder: Path = RULES) -> list[Rule]:
    return [Rule(f.stem, f.parent.name, yaml.safe_load(f.read_text(encoding="utf-8"))) for f in sorted(folder.rglob("*.yaml"))]


def problems(rules: list[Rule]) -> list[str]:
    """What Azure would refuse, or what would make a rule useless."""
    out, seen = [], {}
    for r in rules:
        def bad(text, r=r):
            out.append(f"{r.key}: {text}")
        missing = {"id", "name", "severity", "description", "response", "requiredDataConnectors", "queryFrequency", "queryPeriod", "triggerOperator",
                   "triggerThreshold", "tactics", "relevantTechniques", "query", "entityMappings", "version", "kind"} - set(r.data)
        if missing:
            bad(f"missing {', '.join(sorted(missing))}")
            continue
        for kind in ("id", "name"):
            if other := seen.get(r.data[kind]):
                bad(f"same {kind} as {other}")
            seen[r.data[kind]] = r.key
        if r.severity not in SEVERITIES:
            bad(f"unknown severity {r.severity}")
        if not timedelta(minutes=5) <= r.frequency <= timedelta(days=14) or not r.frequency <= r.period <= timedelta(days=14):
            bad("the query must run every 5 minutes to 14 days, on a period at least as long")
        if r.period >= timedelta(days=2) and r.frequency < timedelta(hours=1):
            bad("a period of 2 days or more needs at least an hour between two runs")
        if unknown := set(r.tactics) - set(TACTICS):
            bad(f"unknown tactic {unknown}")
        if not all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in r.relevantTechniques):
            bad("a technique must look like T1078 or T1078.004")
        if unknown := set(r.tables) - set(TABLES):
            bad(f"unknown table {unknown}")
        if unused := [t for t in r.tables if not re.search(rf"\b{t}\b", r.query)]:
            bad(f"declared but not used: {unused}")
        if len(r.query) > 10000 or len(r.name) > 256 or len(r.description) > 5000:
            bad("too long for Azure")
        if len(r.entityMappings) > 5:
            bad("more than 5 entities")
        for e in r.entityMappings:
            for f in e["fieldMappings"]:
                if f["identifier"] not in IDENTIFIERS.get(e["entityType"], ()):
                    bad(f"unknown entity {e['entityType']}.{f['identifier']}")
                if not re.search(rf"\b{f['columnName']}\b", r.query):
                    bad(f"the entity {e['entityType']} reads a column that does not exist: {f['columnName']}")
    return out


def for_azure(rules: list[Rule]) -> list[dict]:
    """The rules in the form that the Bicep template sends to Microsoft Sentinel."""
    return [{"id": r.id, "group": r.folder, "properties": {
        "displayName": r.name, "description": f"{r.description}\n\nWhat to do: {r.response}", "severity": r.severity, "enabled": True, "query": r.query,
        "queryFrequency": iso(r.queryFrequency), "queryPeriod": iso(r.queryPeriod), "triggerOperator": "GreaterThan", "triggerThreshold": r.triggerThreshold,
        "suppressionDuration": "PT5H", "suppressionEnabled": False, "tactics": r.tactics,
        "techniques": sorted({t.split(".")[0] for t in r.relevantTechniques}),
        "entityMappings": r.entityMappings, "eventGroupingSettings": {"aggregationKind": "AlertPerResult"},
        "incidentConfiguration": {"createIncident": r.severity != "Informational", "groupingConfiguration": {
            "enabled": True, "reopenClosedIncident": False, "lookbackDuration": "PT5H", "matchingMethod": "AllEntities",
            "groupByEntities": [], "groupByAlertDetails": [], "groupByCustomDetails": []}}}} for r in rules]
