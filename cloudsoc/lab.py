"""Run the rules as Microsoft Sentinel does: each one at its own rhythm, on its own period of time."""
from __future__ import annotations

import json
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from .kusto import Kusto, KustoError
from .rules import SEVERITIES, Rule
from .tables import TABLES


@dataclass
class Alert:
    rule: Rule
    raised: datetime
    row: dict

    @property
    def text(self) -> str:
        return json.dumps(self.row, ensure_ascii=False, default=str).lower()

    def entity(self, kind: str) -> str:
        for e in self.rule.entityMappings:
            if e["entityType"] == kind and (value := self.row.get(e["fieldMappings"][0]["columnName"])):
                return str(value)
        return ""


@dataclass
class Result:
    id: str
    title: str
    expected: list[str]
    alerts: list[Alert] = field(default_factory=list)

    @property
    def missing(self) -> list[str]:
        return [r for r in self.expected if r not in {a.rule.key for a in self.alerts}]

    @property
    def detected(self) -> bool:
        return not self.missing

    @property
    def any(self) -> bool:
        """For recordings: at least one of the rules that could see it."""
        return len(self.missing) < len(self.expected)


def parse(value: str) -> datetime:
    value = re.sub(r"(\.\d{6})\d+", r"\1", value.replace("Z", "+00:00"))
    moment = datetime.fromisoformat(value)
    return moment if moment.tzinfo else moment.replace(tzinfo=UTC)


def _at(moment: datetime) -> str:
    return f"datetime({moment.astimezone(UTC):%Y-%m-%dT%H:%M:%S.%f}Z)"


def query(rule: Rule, end: datetime) -> str:
    """The query of the rule, as if it was now this moment. Sentinel also limits every table to the period of the rule."""
    limits = [f'let {t} = table("{t}") | where TimeGenerated between ({_at(end - rule.period)} .. {_at(end)});' for t in TABLES if re.search(rf"\b{t}\b", rule.query)]
    return "\n".join([f"set query_now = {_at(end)};", *limits, rule.query])


def runs(rule: Rule, start: datetime, end: datetime) -> list[datetime]:
    """When the rule wakes up. The first run comes one interval after the first event."""
    count = int((end - start) / rule.frequency) + 1
    return [start + rule.frequency * n for n in range(1, count + 1)]


def _key(rule: Rule, row: dict) -> str:
    """The same fact found by two runs that overlap is one alert."""
    stable = {k: v for k, v in row.items() if not re.search(r"Time$|TimeGenerated|Failures|Attempts|Requests|Lookups|Files|Bytes", k)}
    return rule.key + json.dumps(stable, sort_keys=True, default=str)


def detect(engine: Kusto, rules: list[Rule], start: datetime, end: datetime) -> list[Alert]:
    jobs = [(r, t) for r in rules for t in runs(r, start, end)]

    def one(job):
        rule, moment = job
        try:
            return [Alert(rule, moment, row) for row in engine.query(query(rule, moment))]
        except KustoError as error:
            raise KustoError(f"{rule.key}: {error}") from None

    with ThreadPoolExecutor(8) as pool:
        found = [a for alerts in pool.map(one, jobs) for a in alerts]
    out, seen = [], set()
    for a in sorted(found, key=lambda a: (a.raised, -SEVERITIES.index(a.rule.severity), a.rule.key)):
        if (key := _key(a.rule, a.row)) not in seen:
            seen.add(key)
            out.append(a)
    return out


def prepare(engine: Kusto, watchlist: list[dict] | None = None) -> None:
    """Empty workspace, with the function that Sentinel adds to read a watchlist."""
    engine.create()
    items = json.dumps(watchlist or [], ensure_ascii=False)
    engine.command(".create-or-alter function _GetWatchlist(name:string) { print Item = dynamic(" + items + ") | mv-expand Item "
                   "| where name == 'PhishingIndicators' and isnotnull(Item) | project SearchKey = tostring(Item.Value), Kind = tostring(Item.Kind), "
                   "Value = tostring(Item.Value), Note = tostring(Item.Note) }")


def spread(rows: list[tuple[str, dict]]) -> tuple[datetime, datetime]:
    times = [parse(row["TimeGenerated"]) for _, row in rows]
    return min(times) - timedelta(seconds=1), max(times) + timedelta(seconds=1)


def scenario(s, alerts: list[Alert]) -> Result:
    """An alert only counts if it names the account, the address or the resource of this attack."""
    return Result(s.id, s.title, s.rules, [a for a in alerts if a.rule.key in s.rules and all(m.lower() in a.text for m in s.marks)])
