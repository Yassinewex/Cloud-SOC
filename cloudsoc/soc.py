"""Send alerts to the SOC platform (https://github.com/Yassinewex/SOC)."""
from __future__ import annotations

import json
import urllib.error
import urllib.request

from .lab import Alert

SEVERITY = {"informational": "faible", "low": "faible", "medium": "moyenne", "high": "elevee"}


def alert(title: str, text: str, severity: str, when: str, rule: str, mitre: str | None, ip: str = "", account: str = "", host: str = "") -> dict:
    return {k: v for k, v in {
        "description": f"{title}. {text}"[:3900], "gravite": SEVERITY[severity.lower()], "horodatage": when, "regle": f"cloud:{rule}"[:40], "mitre": mitre,
        "ip": ip, "utilisateur": account.split("\\")[-1].split("@")[0][:80], "equipement": host.split(".")[0]}.items() if v}


def proof(a: Alert, limit: int = 900) -> str:
    """The line found by the rule, in words."""
    shown = []
    for name, value in a.row.items():
        if value in (None, "", [], "[]") or name.endswith("Id"):
            continue
        shown.append(f"{name}: {', '.join(map(str, value)) if isinstance(value, list) else value}")
    text = " | ".join(shown)
    return text if len(text) <= limit else text[:limit] + "…"


def to_soc(a: Alert) -> dict:
    return alert(a.rule.name, f"{a.rule.description}\n{proof(a)}", a.rule.severity, a.raised.strftime("%Y-%m-%dT%H:%M:%SZ"), a.rule.key,
                 a.rule.relevantTechniques[0], a.entity("IP"), a.entity("Account"), a.entity("Host"))


def post(url: str, token: str, body: dict) -> None:
    if not url.startswith(("http://", "https://")):
        raise ValueError("The address must start with http:// or https://")
    request = urllib.request.Request(url.rstrip("/") + "/api/alertes", json.dumps(body).encode(),                      # noqa: S310 (checked above)
                                     {"Content-Type": "application/json", "Authorization": f"Bearer {token}"})
    try:
        urllib.request.urlopen(request, timeout=20).close()                                                            # noqa: S310
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"The SOC refused an alert ({error.code}): {error.read().decode(errors='replace')[:300]}") from None
    except urllib.error.URLError as error:
        raise RuntimeError(f"The SOC does not answer at {url}: {error.reason}") from None


def send(alerts: list[Alert], url: str, token: str) -> int:
    for a in alerts:
        post(url, token, to_soc(a))
    return len(alerts)
