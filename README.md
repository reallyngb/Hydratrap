# HydraTrap — Adaptive Multi-Service Intelligence Honeypot

A deception platform that runs realistic fake SSH, FTP, and HTTP services,
classifies attacker behaviour in real time, maps it to MITRE ATT&CK, and
surfaces everything in a live SOC-style dashboard.

Built as a detection-engineering / SOC portfolio project — not a copy of
Cowrie, Dionaea, or T-Pot. Every service, the detection engine, the rule
engine, and the dashboard are implemented from scratch in this repo.

![status](https://img.shields.io/badge/status-portfolio--project-e8a33d)
![python](https://img.shields.io/badge/python-3.12-blue)
![license](https://img.shields.io/badge/license-MIT-lightgrey)

---

## Why this exists

Most honeypot portfolio projects are a fake SSH server with a login log.
That demonstrates networking, not the job. HydraTrap is built to show the
actual skills a SOC/detection-engineering/pentest role hires for:

| Skill area | Where it shows up |
|---|---|
| Secure async Python architecture | `core/eventbus.py`, decoupled services |
| Detection engineering | `detections/signatures.py`, `detections/rule_engine.py` |
| Threat intelligence structuring | `database/models.py`, `/intelligence` API |
| MITRE ATT&CK mapping | `detections/mitre.py` |
| SOC tooling / dashboards | `dashboard/` |
| API design | `api/main.py` (FastAPI, Swagger at `/docs`) |
| Containerisation | `docker-compose.yml`, `docker/Dockerfile` |
| CI/CD | `.github/workflows/ci.yml` |
| Testing | `tests/` (signature, rule engine, integration, API) |

## Threat model

HydraTrap is a **low/medium-interaction deception platform**: attackers
get a convincing protocol handshake and scripted responses, but no
command they send is ever actually executed, no file they upload is ever
actually stored, and no credential they submit is checked against a real
system. The honeypot's own attack surface is deliberately small:
no `eval()`/`exec()` on attacker input, no shell-out to the host OS,
rate-limited response timing, and the management API (`api/main.py`) is
strictly read-only against the database — it cannot reach the fake
services or the host.

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for full Mermaid
diagrams. In short: fake services publish structured events to an
in-process event bus → two independent subscribers (persistence,
detection engine) consume them → a read-only FastAPI layer serves the
dashboard.

## Features

- **Three fake services** (SSH via real `asyncssh` handshake, FTP, HTTP)
  with randomised banners, realistic response delays, and a scripted fake
  filesystem/shell.
- **Signature-based detection**: SQLi, command injection, path traversal,
  reverse shells, PowerShell execution, and fingerprinting of Nmap,
  Masscan, Gobuster, Nikto, Hydra, Medusa, sqlmap by behaviour/user-agent.
- **Sigma-style YAML rule engine** (`rules/*.yaml`) for threshold/
  correlation rules — e.g. 20+ failed logins from one IP in 60 seconds.
- **MITRE ATT&CK mapping** with confidence scores and evidence, stored
  per alert.
- **Live dashboard**: session table with click-to-replay, alert feed,
  MITRE heatmap, top credentials attempted, top source IPs, sessions-by-
  service chart. Dark SOC-console theme, polls the API every 5s.
- **REST API** (`/sessions`, `/alerts`, `/intelligence`, `/statistics`,
  `/mitre`, `/export`) with Swagger docs at `/docs`.
- **Export**: JSON, CSV, Markdown report, and a minimal valid STIX 2.1
  bundle.
- **Docker Compose** one-command deployment with Postgres.
- **CI**: lint (ruff), format check (black), type check (mypy), tests
  (pytest), dependency audit (pip-audit).

## What's intentionally out of scope (see [Roadmap](#roadmap))

To ship something real rather than a half-finished 9-service platform,
this build covers SSH/FTP/HTTP in depth rather than all nine services in
the original design brief, and doesn't include ML-based anomaly
clustering, LLM session summaries, or SIEM/Slack forwarding. Those are
listed under Roadmap as the natural next increments, not left as TODOs in
the code.

---

## Quickstart (local, no Docker)

Requires Python 3.12+.

```bash
git clone <this-repo>
cd hydratrap
pip install -r requirements.txt
python run.py
```

This starts everything in one process:

| Service | Address |
|---|---|
| Fake SSH | `localhost:2222` |
| Fake FTP | `localhost:2121` |
| Fake HTTP | `localhost:8080` |
| API + Swagger docs | `http://localhost:8000/docs` |
| Dashboard | `http://localhost:8000/dashboard/` |

Data is stored in a local `hydratrap.db` SQLite file by default — no
external database needed to try it out.

## Quickstart (Docker Compose)

```bash
docker compose up
```

Builds the app image, starts Postgres, waits for its healthcheck, then
starts HydraTrap against Postgres instead of SQLite. Same ports as above.

## Running the tests

```bash
pytest -q       # 27 tests: signatures, rule engine, integration, API
ruff check .
black --check .
```

---

## MITRE ATT&CK mapping

`detections/mitre.py` is a small, auditable table — every alert's
technique ID traces back to exactly one detector. Examples:

| Signature | Technique | Tactic |
|---|---|---|
| `bruteforce_login` | T1110.001 – Password Guessing | Credential Access |
| `credential_stuffing` | T1110.004 – Credential Stuffing | Credential Access |
| `sql_injection` | T1190 – Exploit Public-Facing Application | Initial Access |
| `port_scan` | T1046 – Network Service Discovery | Discovery |
| `recon_tool_nmap` | T1595.001 – Scanning IP Blocks | Reconnaissance |
| `reverse_shell` | T1059.004 – Unix Shell | Execution |
| `ftp_anonymous_login` | T1078 – Valid Accounts | Initial Access |

Full table in [`detections/mitre.py`](detections/mitre.py).

## Example attack walkthrough

This is real output from running the project locally and sending it
scripted attack traffic (FTP anonymous login + credential attempts, an
HTTP SQL-injection payload with the `sqlmap` user-agent, and a request
carrying the `Nmap Scripting Engine` user-agent):

```
GET /statistics
{"total_sessions": 26, "total_alerts": 14,
 "sessions_by_service": {"ftp": 23, "http": 3},
 "alerts_by_severity": {"high": 3, "medium": 10, "low": 1}}

GET /alerts (excerpt)
[FTP]  ftp_anonymous_login   severity=low     confidence=0.40
[FTP]  bruteforce_login      severity=medium  confidence=0.60  "13 failed logins from this IP in the window"
[HTTP] sql_injection         severity=high    confidence=0.90  "User-agent matched known tool fingerprint: 'sqlmap'"
[HTTP] sql_injection         severity=high    confidence=0.85  "Payload matched SQL injection pattern"
[HTTP] recon_tool_nmap       severity=high    confidence=0.90  "User-agent matched known tool fingerprint: 'nmap'"

GET /mitre
T1078      Valid Accounts              Initial Access       count=1
T1110.001  Password Guessing           Credential Access    count=10
T1190      Exploit Public-Facing App   Initial Access        count=2
T1595.001  Scanning IP Blocks          Reconnaissance        count=1
```

Every one of those alerts is clickable in the dashboard's session replay
view, showing the full sequence of raw events (commands, requests,
credentials) that produced it.

## Screenshots

The dashboard is a dark SOC-console theme: a KPI strip (sessions/alerts/
unique IPs), a session table with click-to-replay, an alert feed sorted
by severity, a MITRE ATT&CK heatmap, top-credentials panels, and a
sessions-by-service chart. Run `python run.py` and visit
`http://localhost:8000/dashboard/` to see it live against real traffic.

## Roadmap

- [ ] Remaining services from the original design brief: SMB, RDP,
      Telnet, Redis, MySQL
- [ ] Lightweight ML anomaly clustering (attacker similarity, campaign
      correlation) as originally scoped
- [ ] LLM-assisted natural-language session summaries
- [ ] Slack/Discord webhook alerts for high-confidence detections
- [ ] SIEM forwarding (Elastic/Wazuh) for alerts
- [ ] Terraform module for cloud deployment

## Contributing

This is a personal portfolio project, but issues/PRs pointing out bugs or
detection gaps are welcome — that kind of scrutiny is exactly what a real
detection engineering team would apply.

## License

MIT — see [LICENSE](LICENSE).
