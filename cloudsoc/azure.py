"""Two things that need a real Azure: read the incidents of Microsoft Sentinel for the SOC, and close the door on a stolen account.

The sign-in is the one of the Azure command line (az login). No password and no key is kept here.
"""
from __future__ import annotations

import json
import re
import shutil
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

from . import soc

MANAGEMENT, GRAPH, VERSION = "https://management.azure.com", "https://graph.microsoft.com", "2024-03-01"
SENT = Path(".cloudsoc-sent.json")


def token(resource: str) -> str:
    az = shutil.which("az")
    if not az:
        raise RuntimeError("Install the Azure command line, then run: az login")
    done = subprocess.run([az, "account", "get-access-token", "--resource", resource, "--query", "accessToken", "-o", "tsv"],                 # noqa: S603
                          capture_output=True, text=True)
    if done.returncode:
        raise RuntimeError(f"Azure refused: {done.stderr.strip()[:300]}")
    return done.stdout.strip()


def call(method: str, url: str, key: str, body: dict | None = None) -> dict:
    data = json.dumps(body).encode() if body is not None else b"" if method == "POST" else None
    request = urllib.request.Request(url, data, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, method=method)      # noqa: S310
    try:
        with urllib.request.urlopen(request, timeout=30) as answer:                                                    # noqa: S310
            text = answer.read()
            return json.loads(text) if text else {}
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Azure refused ({error.code}): {error.read().decode(errors='replace')[:300]}") from None


def _entities(found: dict) -> dict:
    out = {}
    for e in found.get("entities", []):
        p = e.get("properties", {})
        value = {"Account": p.get("accountName") or p.get("friendlyName"), "Ip": p.get("address"), "Host": p.get("hostName")}.get(e.get("kind"))
        if value:
            out.setdefault(e["kind"], value)
    return out


def incidents(subscription: str, group: str, workspace: str, hours: int, key: str, base: str = MANAGEMENT) -> list[tuple[str, dict]]:
    """New incidents -> (id, alert for the SOC)."""
    root = (f"{base}/subscriptions/{subscription}/resourceGroups/{group}/providers/Microsoft.OperationalInsights/workspaces/{workspace}"
            "/providers/Microsoft.SecurityInsights/incidents")
    since = (datetime.now(UTC) - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = f"{root}?" + urllib.parse.urlencode({"api-version": VERSION, "$filter": f"properties/createdTimeUtc ge {since}", "$orderby": "properties/createdTimeUtc asc"})
    out = []
    while url:
        page = call("GET", url, key)
        for i in page.get("value", []):
            p = i["properties"]
            who = _entities(call("POST", f"{root}/{i['name']}/entities?api-version={VERSION}", key))
            techniques = p.get("additionalData", {}).get("techniques") or []
            out.append((i["name"], soc.alert(
                p["title"], f"{p.get('description') or ''}\nMicrosoft Sentinel incident {p.get('incidentNumber')}: {p.get('incidentUrl', '')}", p["severity"],
                p["createdTimeUtc"][:19] + "Z", "sentinel", techniques[0] if techniques else None, who.get("Ip", ""), who.get("Account", ""), who.get("Host", ""))))
        url = page.get("nextLink")
    return out


def sync(new: list[tuple[str, dict]], url: str, key: str, memory: Path = SENT) -> int:
    """Send each incident once, even if the command runs every five minutes."""
    sent = json.loads(memory.read_text(encoding="utf-8")) if memory.exists() else []
    count = 0
    for name, body in new:
        if name not in sent:
            soc.post(url, key, body)
            sent.append(name)
            count += 1
            memory.write_text(json.dumps(sent[-5000:]), encoding="utf-8")
    return count


def contain(account: str, keep: list[str], apply: bool, key: str = "", base: str = GRAPH) -> list[str]:
    """Close every session of an account and block it. Without apply, only say what would be done."""
    if not re.fullmatch(r"[^@\s/?#]+@[^@\s/?#]+\.[^@\s/?#]+", account):
        raise ValueError("Give the full name of the account, such as name@company.com")
    if account.lower() in {k.lower() for k in keep}:
        raise ValueError(f"{account} is an emergency account: it is never blocked by a script")
    user = f"{base}/v1.0/users/{urllib.parse.quote(account)}"
    steps = [("Block the account", "PATCH", user, {"accountEnabled": False}), ("Close every session", "POST", f"{user}/revokeSignInSessions", None)]
    for _, method, address, body in steps if apply else []:
        call(method, address, key, body)
    return [text for text, *_ in steps]
