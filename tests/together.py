"""All the projects together: phishing email -> list in Sentinel -> attack in the cloud and on Windows -> alerts in the SOC.

python tests/together.py ../Phishing-Analyzer ../Detection-Lab ../SOC
"""
from __future__ import annotations

import gzip
import json
import os
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
PORT = 5188
URL = f"http://127.0.0.1:{PORT}"
CREATE_USER = """
import hashlib, sys
from app import create_app, db
from app.models import User, JetonAPI
with create_app().app_context():
    user = User(username="lab", nom_complet="Lab", email="lab@soc.local", role="analyste_l2", doit_changer_mdp=False)
    user.set_password(sys.argv[1] + "Aa1!")
    db.session.add(user)
    db.session.flush()
    db.session.add(JetonAPI(nom="lab", empreinte=hashlib.sha256(sys.argv[1].encode()).hexdigest(), prefixe=sys.argv[1][:10], user_id=user.id))
    db.session.commit()
"""
SIGMA = """
import gzip, json, sys
from detectionlab import engine
from detectionlab.events import Event
found = engine.detect(engine.load(), [Event(e) for e in json.loads(gzip.decompress(open(sys.argv[1], "rb").read()))])
print(json.dumps(sorted({a.rule.name for a in found})))
"""


def run(*command, folder: Path, env: dict | None = None) -> str:
    done = subprocess.run([sys.executable, *map(str, command)], cwd=folder, env=os.environ | {"PYTHONUTF8": "1"} | (env or {}),  # noqa: S603
                          capture_output=True, text=True, encoding="utf-8")
    if done.returncode:
        sys.exit(f"{command[:4]} failed\n{done.stdout[-2000:]}\n{done.stderr[-3000:]}")
    return done.stdout


def ask(path: str, token: str) -> dict:
    request = urllib.request.Request(URL + path, headers={"Authorization": f"Bearer {token}"})    # noqa: S310
    with urllib.request.urlopen(request, timeout=10) as answer:                                   # noqa: S310
        return json.load(answer)


def same_as_sigma(lab_folder: Path) -> None:
    """The KQL translation must find exactly what the Sigma rules find on the same Windows events."""
    sys.path.insert(0, str(HERE))
    from cloudsoc import lab, rules
    from cloudsoc.kusto import Kusto
    from cloudsoc.tables import from_windows
    sample = HERE / "samples" / "windows.json.gz"
    expected = json.loads(run("-c", SIGMA, sample, folder=lab_folder))
    engine, rows = Kusto(), [from_windows(e) for e in json.loads(gzip.decompress(sample.read_bytes()))]
    engine.start()
    lab.prepare(engine)
    engine.load(rows)
    found = sorted({a.rule.key for a in lab.detect(engine, [r for r in rules.load() if r.folder == "local"], *lab.spread(rows))})
    if found != expected:
        sys.exit(f"KQL and Sigma do not agree: {set(found) ^ set(expected)}")
    print(f"KQL and Sigma find the same {len(found)} things in the Windows events")


def main(phishing: Path, lab_folder: Path, soc: Path) -> None:
    same_as_sigma(lab_folder)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as folder:
        token, found = "soc_" + secrets.token_urlsafe(32), Path(folder) / "found.json"
        found.write_text(run("-m", "phishing", "check", phishing / "samples" / "bank_link.eml", "--json", folder=phishing), encoding="utf-8")
        (HERE / "infra" / "phishing.csv").unlink()                  # the list must come from the email, not from the repository
        print(run("-m", "cloudsoc", "watchlist", found, folder=HERE))
        env = {"DATABASE_URL": f"sqlite:///{(Path(folder) / 'soc.db').as_posix()}", "SECRET_KEY": secrets.token_hex(32), "PORT": str(PORT)}
        run("-c", CREATE_USER, token, folder=soc, env=env)
        server = subprocess.Popen([sys.executable, "run.py"], cwd=soc, env=os.environ | env, stdout=subprocess.DEVNULL)           # noqa: S603
        try:
            for _ in range(40):
                try:
                    before = ask("/api/alertes", token)["total"]
                    break
                except OSError:
                    time.sleep(0.5)
            else:
                sys.exit("SOC did not start")
            print(run("-m", "cloudsoc", "demo", "--strict", "--soc", URL, folder=HERE, env={"SOC_TOKEN": token}))
            after = ask("/api/alertes?limit=500", token)
        finally:
            server.terminate()
            server.wait(10)
    created = {a["regle"] for a in after["resultats"]}
    print("Alerts in the SOC:", after["total"] - before)
    for wanted in ("cloud:phishing_link_opened", "cloud:phishing_then_cloud_sign_in", "cloud:mass_deletion", "cloud:event_log_cleared"):
        if wanted not in created:
            sys.exit(f"No alert {wanted} in the SOC")
    print("The email, the computer, the cloud and the server are all in the SOC")


if __name__ == "__main__":
    main(*(Path(p).resolve() for p in sys.argv[1:4]))
