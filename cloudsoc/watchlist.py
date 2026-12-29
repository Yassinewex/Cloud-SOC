"""The list of phishing sites, files and senders. It comes from Phishing-Analyzer (https://github.com/Yassinewex/Phishing-Analyzer)."""
from __future__ import annotations

import csv
import json
from pathlib import Path

from .rules import INFRA

FILE, COLUMNS = INFRA / "phishing.csv", ["Kind", "Value", "Note"]
KINDS = {"domain", "url", "sha256", "filename", "email"}


def read(path: Path = FILE) -> list[dict]:
    with path.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _clean(value: str) -> str:
    # Phishing-Analyzer writes ' before a value that a spreadsheet would run as a formula
    return value[1:] if value[:1] == "'" and value[1:2] in tuple("=+-@\t") else value


def _objects(text: str) -> list[dict]:
    decoder, i, out = json.JSONDecoder(), 0, []
    while i < len(text):
        if text[i].isspace():
            i += 1
            continue
        value, i = decoder.raw_decode(text, i)
        out += value if isinstance(value, list) else [value]
    return out


def indicators(path: Path) -> list[dict]:
    """From the CSV of the web page, or from the output of: python -m phishing check --json"""
    raw = path.read_bytes()
    text = raw.decode("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")       # PowerShell writes > in UTF-16
    if text.lstrip()[:1] in "[{":
        rows = [i for mail in _objects(text) for i in mail.get("indicators", [])]
    else:
        rows = list(csv.DictReader(text.splitlines()))
    out = [{"Kind": r.get("type", ""), "Value": _clean(r.get("value") or ""), "Note": r.get("note") or ""} for r in rows]
    if not out or any(r["Kind"] not in KINDS or not r["Value"] for r in out):
        raise ValueError(f"{path.name} is not a list of indicators from Phishing-Analyzer")
    return out


def add(paths: list[Path], target: Path = FILE) -> tuple[int, int]:
    """Add the indicators to the list. Returns how many are new, and the total."""
    rows = read(target) if target.exists() else []
    known, before = {r["Value"].lower() for r in rows}, len(rows)
    for path in paths:
        for row in indicators(path):
            if row["Value"].lower() not in known:
                known.add(row["Value"].lower())
                rows.append(row)
    with target.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, COLUMNS, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    return len(rows) - before, len(rows)
