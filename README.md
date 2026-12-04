# Vigil

**A small Security Information and Event Management system.** It parses four kinds of logs, detects attacks with a streaming rule engine and a from-scratch Isolation Forest, scores alerts by risk, and groups related alerts into incidents mapped to MITRE ATT&CK and the Cyber Kill Chain. A built-in attack simulator, with realistic background noise, measures how well it all works. Pure Python with no dependencies; the HTML report loads Apache ECharts from a CDN for its charts.

![dashboard](docs/dashboard-preview.png)

## Quick start

```bash
python -m vigil evaluate --report report.html     # simulate 9 days, detect, score against ground truth
python -m vigil simulate data/sample              # just generate the logs
python -m vigil run data/sample --report r.html   # analyze any folder of logs
python -m unittest discover -s tests                 # 21 tests
```

## Results

Measured on the simulator's 9 days of logs (17,302 events, 10 labeled attacks). Precision and recall count the 14 actionable alerts; the 190 informational alerts from background noise are listed in the report but not scored:

| | Rules only | Rules + anomaly detection |
|---|---|---|
| Precision | 91.7% | **92.9%** |
| Recall | 80% | **90%** |
| F1 | 0.854 | **0.914** |

- The one false positive is real-world noise: IT created an account for a new hire, which the "new account" rule can't tell apart from an attacker's.
- **The stolen-credential login (A10) is only caught by the anomaly detector.** It uses a valid password with no failures, so no rule can match it.
- **The slow port scan (A9) is missed on purpose.** It probes one port every ~70 seconds, below the 25-ports-per-minute rule. It shows a real limit of threshold rules; see "Next steps".
- Results are identical across 10 different random seeds.

These numbers come from synthetic data I designed, so they show the system works as intended, not how it would do on a real network.

## Architecture

```
auth.log ──────┐
web_access.log ├─► parsers ─► normalized ─► rule engine ──────┐
windows.jsonl  │              events      ► isolation forest ─┼─► risk scoring ─► correlation ─► report
firewall.csv ──┘              (time-ordered)                   │   (intel, assets)  (union-find)
```

### 1. Parsing and normalization (`parsers.py`)
Linux sshd syslog, Apache/nginx combined access logs, Windows Security events (4624 logon, 4625 failed logon, 4720 account created, 4732 group member added), and firewall CSV. Each becomes one common `Event` type and they merge into a single time-ordered stream, which is what makes cross-source detection possible.

### 2. Streaming rule engine (`rules.py`)
Rules are JSON data (`vigil/data/default_rules.json`), so a new detection needs no code. Four rule types:

| Type | Example | How it works |
|---|---|---|
| `match` | account added to Administrators | single event |
| `threshold` | 10 failed logins in 5 min | sliding-window deque per group |
| `distinct` | 25 different ports in 60 s | deque plus a value Counter, so the distinct count is O(1) |
| `sequence` | 8 failures, **then** a success | per-group state machine |

Each event costs O(1) amortized time however large the window is. Repeats during a cooldown fold into the existing alert, so 400 scanner hits produce **one** alert with `count=388`, not 400 alerts.

### 3. Anomaly detection (`anomaly.py`)
An **Isolation Forest** implemented from the 2008 paper (Liu, Ting and Zhou). It builds random trees that split on random features; outliers get isolated in fewer splits. Score: `s(x) = 2^(−E[h(x)] / c(ψ))`, where `c(n) = 2H(n−1) − 2(n−1)/n`.

Each user-hour with a successful login becomes a feature vector: logins, failures, distinct IPs, distinct hosts, **share of IPs never seen for this user**, hour of day encoded as sin/cos (so 23:00 and 00:00 are close), and a weekend flag. It trains on 7 days of normal behavior and sets its threshold from the training data's 99.5th percentile, with no labels needed. It learns that the backup account logging in at 2 a.m. is normal, but c.nguyen logging on at 3 a.m. from a new IP to 4 machines is not.

### 4. Risk scoring (`scoring.py`)
`score = severity × 10 × confidence × asset weight × threat-intel weight`, capped at 100, with **CVSS v3 bands** for labels (Low / Medium / High / Critical). The domain controller weighs 1.5×. An IP on the threat intel feed (CIDR matching, most specific prefix wins) adds up to 1.5×, scaled by the feed's confidence.

### Informational rules and alert evidence (`describe.py`)
Three low-severity rules (`SSH-AUTH-FAIL`, `WEB-PROBE`, `FW-INBOUND-DENY`) catch the background noise. Like informational alerts in a real SOC tool, they are listed for context but not correlated into incidents or counted in precision. The slow port scan (A9) that the main rules miss does show up here as repeated blocked connections.

Each alert's text is built from the events that matched it, e.g. `Sequence matched: 40 failed SSH logins followed by auth success for user 'deploy' from 203.0.113.77 on jumpbox-eu1 within 4m10s.`

### 5. Correlation (`correlate.py`)
Alerts that share an IP or account and happen within 2 hours of each other are merged into one incident using **union-find** (path compression and union by size). Links chain together: the port scan and brute force share an IP, the brute force and new admin account share the user `deploy`, so one incident tells the whole story:

```
INC-001 score 100  [Reconnaissance > Exploitation > Installation]
   TCP port scan → Brute force: repeated auth failures → Brute force followed by successful login
   → Anomalous logon → Local user account created → Member added to privileged group
```

Incidents that cover more Kill Chain stages score higher.

### 6. Attack simulator and evaluation (`simulate.py`, `evaluate.py`)
The simulator models 24 employees, a domain controller (`dc01.corp.local`), file server, SSH jump box (`jumpbox-eu1`), web shop (`prod-web-02`), database, a nightly backup job, CI deploys and an IT admin onboarding a new hire. On top of that it adds internet background noise every day: SSH guessing bots, web probes for files like `/.env` and `/wp-login.php`, and blocked inbound connections to RDP, SMB and telnet. It injects 10 labeled attacks:

| ID | Attack | ATT&CK |
|---|---|---|
| A1–A3 | Port scan → SSH brute force succeeds → hidden admin account created | T1046, T1110.001, T1078, T1136.001, T1098 |
| A4 | SSH brute force (fails) | T1110.001 |
| A5 | Password spray, 22 accounts | T1110.003 |
| A6 | SQL injection (sqlmap) | T1190 |
| A7 | Path traversal | T1190 |
| A8 | Directory brute force (gobuster) | T1595.003 |
| A9 | Slow port scan (evasion) | T1046 |
| A10 | Stolen password used at 3 a.m. | T1078 |

All IPs come from ranges reserved for documentation (RFC 5737) and private ranges.

## Project layout

```
vigil/
  events.py      common Event type
  parsers.py     four log formats
  rules.py       streaming rule engine + alert aggregation
  anomaly.py     Isolation Forest + behavioral features
  intel.py       threat intel feed with CIDR matching
  scoring.py     risk scores and CVSS-style labels
  correlate.py   union-find incident building
  mitre.py       ATT&CK techniques and Kill Chain phases
  simulate.py    synthetic network and attacks
  evaluate.py    precision, recall, F1, time to detect
  describe.py    evidence text for each alert
  report.py      HTML report (tabs, ECharts timeline)
  data/inventory.json  internal IP -> hostname, used to enrich alert evidence
  data/          default rules, sample threat intel, asset weights
tests/           unit and end-to-end tests
```

## About this project

Built with Claude's help. I'm working through how each part works and extending it, starting with the detection rules.

## Next steps

- **Catch slow scans**: a second, long-window distinct rule (e.g. 50 ports in 3 hours), or count distinct ports per source per day as an anomaly feature.
- Allowlist support, so known admin activity like onboarding is labeled instead of alerted.
- Live mode that tails log files (the engine already processes events one at a time).
- Real threat intel feeds and Sigma rule import.
