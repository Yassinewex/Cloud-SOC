"""Talk to the Kusto engine: the same query language as Microsoft Sentinel, in a container on this computer."""
from __future__ import annotations

import json
import subprocess
import time
import urllib.error
import urllib.request

from .tables import COLUMNS, TABLES

IMAGE = "mcr.microsoft.com/azuredataexplorer/kustainer-linux:latest"
NAME = "cloud-soc-kusto"


class KustoError(RuntimeError):
    """The engine refused a query."""


class Kusto:
    def __init__(self, url: str = "http://127.0.0.1:8080"):
        if not url.startswith(("http://", "https://")):
            raise ValueError("The address must start with http:// or https://")
        self.url = url.rstrip("/")

    def _post(self, kind: str, text: str) -> list[dict]:
        for wait in (1, 3, 6):
            try:
                return self._ask(kind, text)
            except (ConnectionError, urllib.error.URLError):
                # The engine closes some connections while it starts. Never send the same data twice.
                if text.startswith(".ingest"):
                    raise
                time.sleep(wait)
        return self._ask(kind, text)

    def _ask(self, kind: str, text: str) -> list[dict]:
        body = json.dumps({"db": "NetDefaultDB", "csl": text}).encode()
        request = urllib.request.Request(f"{self.url}/v1/rest/{kind}", body, {"Content-Type": "application/json"})      # noqa: S310 (checked above)
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:                                               # noqa: S310
                table = json.load(answer)["Tables"][0]
        except urllib.error.HTTPError as error:
            text = error.read().decode(errors="replace")
            try:
                text = json.loads(text)["error"]["@message"]
            except (ValueError, KeyError, TypeError):
                pass
            raise KustoError(text[:1500]) from None
        names = [c["ColumnName"] for c in table["Columns"]]
        return [dict(zip(names, row, strict=False)) for row in table["Rows"]]

    def query(self, text: str) -> list[dict]:
        return self._post("query", text)

    def command(self, text: str) -> list[dict]:
        return self._post("mgmt", text)

    def ready(self) -> bool:
        try:
            return self._ask("query", "print Ready = 1")[0]["Ready"] == 1
        except (OSError, KustoError):
            return False

    def start(self) -> None:
        """Start the container if nothing answers yet."""
        if self.ready():
            return
        port = self.url.rsplit(":", 1)[-1]
        try:
            subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)                                          # noqa: S603, S607
            done = subprocess.run(["docker", "run", "-d", "--name", NAME, "-e", "ACCEPT_EULA=Y", "-m", "4g",           # noqa: S603, S607
                                   "-p", f"127.0.0.1:{port}:8080", IMAGE], stdout=subprocess.DEVNULL)
        except FileNotFoundError:
            raise RuntimeError("Docker is needed to run the Kusto engine: https://docs.docker.com/get-docker/") from None
        if done.returncode:
            raise RuntimeError("The Kusto engine did not start. Is Docker running?")
        for _ in range(60):
            if self.ready():
                time.sleep(2)
                if self.ready():
                    return
            time.sleep(1)
        raise RuntimeError("The Kusto engine does not answer.")

    def create(self) -> None:
        """Empty tables, as in a new workspace."""
        for name, columns in TABLES.items():
            self.command(f".drop table {name} ifexists")
            self.command(f".create table {name} ({columns})")

    def load(self, rows: list[tuple[str, dict]]) -> None:
        if unknown := {table for table, _ in rows if table not in TABLES}:
            raise ValueError(f"No such table: {unknown}")
        for name in TABLES:
            lines = [json.dumps({k: v for k, v in row.items() if k in COLUMNS[name]}, ensure_ascii=False) for table, row in rows if table == name]
            for i in range(0, len(lines), 1500):
                result = self.command(f'.ingest inline into table {name} with (format="json") <|\n' + "\n".join(lines[i:i + 1500]))
                if any(r.get("HasErrors") for r in result):
                    raise KustoError(f"Rows refused in {name}")
            if lines and (n := self.query(f"{name} | count")[0]["Count"]) != len(lines):
                raise KustoError(f"{name}: {n} rows instead of {len(lines)}")
