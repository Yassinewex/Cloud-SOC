<div align="center">

# ☁️ Cloud-SOC

**Detect attacks on Azure and Microsoft 365 with Microsoft Sentinel, and prove that each rule works.**

[![tests](https://github.com/Yassinewex/Cloud-SOC/actions/workflows/tests.yml/badge.svg)](https://github.com/Yassinewex/Cloud-SOC/actions/workflows/tests.yml)
![Microsoft Sentinel](https://img.shields.io/badge/Microsoft%20Sentinel-87%20KQL%20rules-0078D4)
![Bicep](https://img.shields.io/badge/Infrastructure-Bicep-1F6FEB)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-C0392B)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB)

<img src="docs/images/chain.svg" alt="A phishing email gives a list of sites to Cloud-SOC and rules to Detection-Lab. Cloud-SOC reads the logs of Azure and of the Windows servers. Every project sends its alerts to the SOC" width="900">

[Try it](#-try-it) · [Screenshots](#-screenshots) · [Results](#-results) · [Put it in Azure](docs/deploy.md) · [All the rules](docs/DETECTIONS.md) · [With my other projects](#-with-my-other-projects)

</div>

---

## 📌 Overview
A company has two places to protect: its **office**, with computers and servers, and its **cloud**, with accounts, emails and files. An attacker goes from one to the other. This project watches both in one place.

| Part | What it does |
|---|---|
| **1. Build** | Bicep templates create Microsoft Sentinel, with protected storage and vault, their logs, a budget and a daily limit |
| **2. Collect** | Entra ID, Azure, Microsoft 365, and the Windows servers of the office |
| **3. Detect** | 42 rules for the cloud, and the 45 rule files of [Detection-Lab](https://github.com/Yassinewex/Detection-Lab) translated to KQL for the servers |
| **4. Prove** | Every rule runs in a real Kusto engine, the one that answers KQL queries, on real and invented attacks |
| **5. Respond** | Alerts go to the [SOC](https://github.com/Yassinewex/SOC), and one command blocks a stolen account |

Each rule says why it matters and what to do next. They are all explained on [one page](docs/DETECTIONS.md).

---

## 🚀 Try it

You need [Docker](https://docs.docker.com/get-docker/) and Python 3.11 or newer. **No Azure account.** The first time, Docker downloads about 1.2 GB.

```
git clone https://github.com/Yassinewex/Cloud-SOC
cd Cloud-SOC
pip install -r requirements.txt
python -m cloudsoc demo --report report.html
```

Then open `report.html`. When you have finished: `docker rm -f cloud-soc-kusto`.

| Command | What it does |
|---|---|
| `python -m cloudsoc demo` | Plays a day of attack on a fictional company, and shows what the rules see |
| `python -m cloudsoc ordinary` | Two weeks without any attack: every alert is a false alarm |
| `python -m cloudsoc recorded` | 45 attacks that other people did on real Microsoft tenants |
| `python -m cloudsoc check --queries` | Checks each rule and its query |
| `python -m cloudsoc watchlist FILE` | Adds the sites found by Phishing-Analyzer |
| `python -m cloudsoc contain ACCOUNT` | Blocks a stolen account. Without `--apply`, only says what it would do |

---

## 📸 Screenshots

**One day of attack, from the phishing link to the destruction**

<img src="docs/images/report.png" alt="Report: each step of the attack with its time, marked detected, and the names of the rules that reacted" width="860">

**One alert: the proof, and what to do**

<img src="docs/images/alert.png" alt="An open alert: a phishing link was opened on a computer, then the account was used from an unknown address" width="860">

---

## 📊 Results

| Test | Result |
|---|---|
| 🎯 Attack on the fictional company, from the phishing link to the destruction | **39 of 39** steps detected |
| 🌍 Attacks recorded by [other people](https://github.com/splunk/attack_data) on real tenants | **44 of 45** detected |
| 😌 Two weeks of ordinary work, 3,147 log lines | **1 alert**, level low: the director travels to France |
| 🔁 Windows rules, compared with the original Sigma rules on the same real events | **The same 24** react |

**The first run was not that good.** On the recordings, the rules detected **40 of 45** the first time. I read the five misses and corrected four of them. I had also looked at the format of these logs before writing the rules. So 44 of 45 shows that the rules work on real logs, not that they will catch 98% of new attacks.

**The one that is still missed** is a stolen session used from two addresses in the same city. These logs show nothing strange about it.

**Other limits**
- The templates are compiled and checked with the [security rules of Microsoft](https://azure.github.io/PSRule.Rules.Azure/), but **not yet run on a real subscription**. [The guide](docs/deploy.md) explains each step.
- The company is invented and small. A real one has more habits: watch the alerts for a few days and add your exceptions.
- The rules only see the logs you pay for. Sign-ins need a licence Entra ID P1.

---

## 🧩 With my other projects

| Project | Its part |
|---|---|
| 🚀 [**BreachGate**](https://github.com/Yassinewex/BreachGate) | Attacks a web app like a hacker before launch and gives a ship / don't-ship verdict (DAST) |
| 🎣 [**Phishing-Analyzer**](https://github.com/Yassinewex/Phishing-Analyzer) | Reads a suspicious email and gives the list of bad sites |
| 🔎 [**Detection-Lab**](https://github.com/Yassinewex/Detection-Lab) | Tests the Windows rules with real attacks. They are translated here |
| ☁️ **Cloud-SOC** | Watches the cloud and the office together |
| 🛡️ [**SOC**](https://github.com/Yassinewex/SOC) | Receives the alerts, for triage and investigation |
| 🎯 [**Red-Team-Lab**](https://github.com/Yassinewex/Red-Team-Lab) | Attacks a lab Active Directory and measures how much the rules catch |
| 🔒 [**Cloud-Guard**](https://github.com/Yassinewex/Cloud-Guard) | The prevention half: finds the open doors before an attack, where this project detects it after |
| 🔐 [**DevSecOps-Pipeline**](https://github.com/Yassinewex/DevSecOps-Pipeline) | Prevention in the pipeline: blocks vulnerable code before it ever reaches the cloud |
| 🏢 [**Active Directory lab**](https://github.com/Yassinewex/Active-Directory-IIS-Lab) | The Windows network to protect |

**One attack, five projects.** Sara receives a false email from her bank:

1. **Phishing-Analyzer** says that it is phishing, and gives the name of the site.
2. **Cloud-SOC** finds the computer that opened this site.
3. Less than an hour later, Sara's cloud account is used from an address never seen before. Alone, this is a doubt. After the click, it is an incident.
4. The **SOC** receives both alerts, and the analyst blocks the account.

To do it with your own email, put both projects in the same folder:

```
cd Phishing-Analyzer
pip install -r requirements.txt
python -m phishing check samples/bank_link.eml --json > ../found.json

cd ../Cloud-SOC
python -m cloudsoc watchlist ../found.json
```

**To the SOC.** Create an API token in the SOC platform, put it in the `SOC_TOKEN` variable, and add `--soc http://127.0.0.1:5000` to `demo`.

---

## ✅ Tests

| Test | What is checked |
|---|---|
| Code and files | 26 unit tests, form of every rule, generated files up to date |
| Azure templates | Compiled without any warning, then the security rules of Microsoft |
| Kusto engine | The attack, the two weeks of ordinary work, the 45 recordings, every query |
| All together | Email → list → cloud and Windows → alerts in a running SOC |

## 🗂️ Files

```
rules/      one file for each rule, in the format of Microsoft Sentinel
infra/      Bicep templates, and what they read
cloudsoc/   the test engine, the report and the links with the other projects
samples/    events recorded on a real Windows Server by Detection-Lab
docs/       every rule explained · how to put it in Azure
```

## 🎓 Skills shown
Microsoft Sentinel · KQL · Azure · Entra ID · Microsoft 365 · Bicep (infrastructure as code) · Detection engineering · MITRE ATT&CK · Hybrid security · Python · Continuous testing
