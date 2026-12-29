"""Everything that can be checked without the Kusto engine. The rules themselves are tested by the commands of the workflow."""
import json
import threading
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from cloudsoc import azure, docs, lab, recorded, rules, soc, tables, watchlist
from cloudsoc.company import DAY, Company
from cloudsoc.kusto import Kusto

RULES = rules.load()


@pytest.fixture
def server():
    """A small web server that remembers what it received."""
    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            size = int(self.headers.get("Content-Length") or 0)
            self.server.calls.append((self.command, self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(size) or "null")))
            answer = next((a for part, a in self.server.answers.items() if part in self.path), {})
            self.send_response(answer.pop("status", 200) if isinstance(answer, dict) and "status" in answer else 200)
            self.end_headers()
            self.wfile.write(json.dumps(answer).encode())
        do_GET = do_POST = do_PATCH = _answer

        def log_message(self, *args):
            pass

    web = HTTPServer(("127.0.0.1", 0), Handler)
    web.calls, web.answers, web.url = [], {}, f"http://127.0.0.1:{web.server_port}"
    threading.Thread(target=web.serve_forever, daemon=True).start()
    yield web
    web.shutdown()


# ---------------------------------------------------------------- rules

def test_rules_are_valid():
    assert rules.problems(RULES) == []


def test_generated_files_are_up_to_date():
    assert docs.write(RULES, check=True) == []


def test_a_broken_rule_is_refused():
    bad = rules.Rule("bad", "identity", RULES[0].data | {"severity": "Huge", "queryFrequency": "1m", "tactics": ["Magic"], "relevantTechniques": ["T1"]})
    text = " ".join(rules.problems([bad]))
    for word in ("severity", "every 5 minutes", "tactic", "technique"):
        assert word in text


def test_an_entity_must_exist_in_the_query():
    entity = [{"entityType": "IP", "fieldMappings": [{"identifier": "Address", "columnName": "Nowhere"}]}]
    assert "Nowhere" in " ".join(rules.problems([rules.Rule("bad", "identity", RULES[0].data | {"entityMappings": entity})]))


def test_every_cloud_rule_is_tested_by_an_attack():
    played = {r for s in Company().attacks() for r in s.rules}
    assert {r.key for r in RULES if r.folder != "local"} == played
    assert {r for _, wanted in recorded.RECORDINGS.values() for r in wanted.split()} <= played


def test_format_for_azure():
    one = next(r for r in rules.for_azure(RULES) if r["properties"]["queryPeriod"] == "P14D")
    assert one["properties"]["queryFrequency"] == "PT1H"
    assert all("." not in t for r in rules.for_azure(RULES) for t in r["properties"]["techniques"])


def test_the_agent_collects_what_the_rules_read():
    text = " ".join(docs.events(RULES))
    for event in ("EventID=4625", "EventID=4104", "EventID=22", "EventID=7045"):
        assert event in text
    assert all(e.count("EventID=") <= 20 for e in docs.events(RULES))


# ---------------------------------------------------------------- logs

def test_dates_of_azure():
    assert tables.when("4/26/2023 6:58:15 PM") == "2023-04-26T18:58:15+00:00"
    assert tables.when("4/26/2023 12:05:00 AM") == "2023-04-26T00:05:00+00:00"
    assert tables.when("2023-08-03T21:59:28.5938286Z") == "2023-08-03T21:59:28.5938286Z"


def test_sign_in_becomes_a_row():
    table, row = tables.from_azure({"category": "SignInLogs", "time": "2026-01-01T00:00:00Z", "resultType": 50126, "location": "FR",
                                    "properties": {"userPrincipalName": "a@b.c", "ipAddress": "192.0.2.1", "location": {"countryOrRegion": "MA"}}})
    assert (table, row["ResultType"], row["Location"], row["IPAddress"]) == ("SigninLogs", "50126", "MA", "192.0.2.1")
    assert set(row) <= set(tables.COLUMNS[table])


def test_unknown_logs_are_ignored():
    assert tables.from_azure({"category": "RiskyUsers", "properties": {}}) is None


def test_windows_event_is_escaped():
    _, row = tables.from_windows({"Channel": "Security", "Provider_Name": "x", "EventID": 1, "TimeCreated": "t", "Computer": "pc", "CommandLine": "a <b> & c"})
    assert '<Data Name="CommandLine">a &lt;b&gt; &amp; c</Data>' in row["EventData"]


def test_company_is_always_the_same():
    a, b = Company(), Company()
    assert a.ordinary() == b.ordinary()
    assert [s.rows for s in a.attacks()] == [s.rows for s in b.attacks()]


def test_company_uses_the_real_columns():
    bank = Company()
    for table, row in bank.ordinary() + [r for s in bank.attacks() for r in s.rows]:
        assert set(row) <= set(tables.COLUMNS[table]), table


def test_recordings_are_read_in_every_form():
    assert recorded.read(b'{"a":1}\n{"a":2}') == [{"a": 1}, {"a": 2}]
    assert recorded.read(b'[{"a":1},{"a":2}]') == [{"a": 1}, {"a": 2}]
    assert recorded.read(b'{"a":1}{"a":2}\nbroken {\n{"a":3}') == [{"a": 1}, {"a": 2}, {"a": 3}]


# ---------------------------------------------------------------- schedule

def test_a_rule_runs_at_its_rhythm():
    rule = next(r for r in RULES if r.queryFrequency == "1h")
    times = lab.runs(rule, DAY, DAY + timedelta(hours=3))
    assert times[0] == DAY + timedelta(hours=1)
    assert times[-1] >= DAY + timedelta(hours=3)


def test_a_rule_only_sees_its_period():
    rule = next(r for r in RULES if r.key == "password_guessing")
    text = lab.query(rule, datetime(2026, 1, 1, 12, tzinfo=UTC))
    assert "datetime(2026-01-01T10:00:00.000000Z) .. datetime(2026-01-01T12:00:00.000000Z)" in text
    assert text.startswith("set query_now")


def test_an_alert_must_name_the_right_person():
    attack = Company().attacks()[0]
    rule = next(r for r in RULES if r.key == attack.rules[0])
    assert not lab.scenario(attack, [lab.Alert(rule, DAY, {"Host": "PC-99"})]).detected
    assert lab.scenario(attack, [lab.Alert(rule, DAY, {"Host": "PC-01"})]).detected


def test_kusto_address_and_tables_are_checked():
    with pytest.raises(ValueError, match="http"):
        Kusto("file:///etc/passwd")
    with pytest.raises(ValueError, match="table"):
        Kusto().load([("Nothing", {})])


# ---------------------------------------------------------------- phishing list

def test_phishing_list(tmp_path):
    target = tmp_path / "list.csv"
    web, command = tmp_path / "a.csv", tmp_path / "b.json"
    web.write_text("type,value,note\ndomain,bad.example,link\nfilename,'=x.html,attachment\n", encoding="utf-16")
    command.write_text('{"indicators": [{"type": "domain", "value": "BAD.example", "note": ""}]}\n{"indicators": [{"type": "url", "value": "https://bad.example/", "note": ""}]}',
                       encoding="utf-8")
    assert watchlist.add([web, command], target) == (3, 3)
    assert watchlist.add([web], target) == (0, 3)
    assert [r["Value"] for r in watchlist.read(target)] == ["bad.example", "=x.html", "https://bad.example/"]


def test_a_wrong_file_is_refused(tmp_path):
    wrong = tmp_path / "x.csv"
    wrong.write_text("name,age\nbob,3\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a list"):
        watchlist.indicators(wrong)


# ---------------------------------------------------------------- SOC and Azure

def test_alert_for_the_soc(server):
    rule = next(r for r in RULES if r.key == "password_found")
    alert = lab.Alert(rule, DAY, {"Account": "sara.amrani@northbank.example", "IP": "203.0.113.66", "Failures": 14})
    assert soc.send([alert], server.url, "secret") == 1
    method, path, key, body = server.calls[0]
    assert (method, path, key) == ("POST", "/api/alertes", "Bearer secret")
    assert body["utilisateur"] == "sara.amrani" and body["ip"] == "203.0.113.66" and body["gravite"] == "elevee" and body["regle"] == "cloud:password_found"
    assert "Failures: 14" in body["description"]


def test_soc_errors_are_clear(server):
    server.answers["/api/alertes"] = {"status": 401, "error": "bad token"}
    with pytest.raises(RuntimeError, match="401"):
        soc.post(server.url, "x", {})
    with pytest.raises(ValueError, match="http"):
        soc.post("ftp://x", "x", {})


def test_incidents_go_to_the_soc_once(server, tmp_path):
    server.answers = {
        "/entities": {"entities": [{"kind": "Account", "properties": {"accountName": "sara.amrani"}}, {"kind": "Ip", "properties": {"address": "203.0.113.66"}}]},
        "/incidents?": {"value": [{"name": "one", "properties": {"title": "Password found", "severity": "High", "createdTimeUtc": "2026-12-14T12:07:00.123Z",
                                                                  "incidentNumber": 4, "additionalData": {"techniques": ["T1110"]}}}]}}
    new = azure.incidents("sub", "rg", "log", 24, "key", server.url)
    assert new[0][1]["utilisateur"] == "sara.amrani" and new[0][1]["mitre"] == "T1110" and new[0][1]["horodatage"] == "2026-12-14T12:07:00Z"
    memory = tmp_path / "sent.json"
    assert azure.sync(new, server.url, "token", memory) == 1
    assert azure.sync(new, server.url, "token", memory) == 0


def test_containment_does_nothing_by_default(server):
    assert len(azure.contain("sara@northbank.example", [], False, "", server.url)) == 2
    assert server.calls == []


def test_containment(server):
    azure.contain("sara@northbank.example", [], True, "key", server.url)
    assert [(m, p) for m, p, *_ in server.calls] == [
        ("PATCH", "/v1.0/users/sara%40northbank.example"), ("POST", "/v1.0/users/sara%40northbank.example/revokeSignInSessions")]
    assert server.calls[0][3] == {"accountEnabled": False}


def test_containment_refuses_the_emergency_account():
    with pytest.raises(ValueError, match="emergency"):
        azure.contain("Emergency@northbank.example", ["emergency@northbank.example"], True)
    with pytest.raises(ValueError, match="full name"):
        azure.contain("sara/../admin", [], True)
