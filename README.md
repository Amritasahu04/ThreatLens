# ThreatLens

**See your application's security gaps. Understand their impact. Know what to fix first.**

**[Download Latest Release](https://github.com/Amritasahu04/ThreatLens-/releases/latest)** · [Report a Bug](https://github.com/Amritasahu04/ThreatLens--Web-Application-Vulnerability-Scanner/issues)

![Python](https://img.shields.io/badge/Python-3.13-3776AB) ![FastAPI](https://img.shields.io/badge/FastAPI-009688) ![React](https://img.shields.io/badge/React-19-61DAFB) ![SQLite](https://img.shields.io/badge/SQLite-003B57) ![Scope](https://img.shields.io/badge/Scope-Local%20lab-orange)

ThreatLens is a web application security assessment platform that discovers endpoints, detects security misconfigurations and turns observations into actionable remediation tasks.

![ThreatLens dashboard](docs/images/dashboard.png)

## What makes it different?

| Engine | What it does |
| --- | --- |
| **ThreatVerify** | Rechecks selected findings and assigns confidence. |
| **ThreatMap** | Visualizes endpoints, forms, parameters and findings. |
| **ThreatChain** | Correlates related weaknesses into potential risk scenarios. |
| **ThreatTrack** | Tracks new, persistent and resolved observations across scans. |
| **ThreatFix** | Prioritizes fixes and provides remediation guidance. |

Also includes PDF, JSON, CSV and SARIF exports, severity-based quality gates, detection benchmarks and GitHub Actions CI.

<details>
<summary>Explore ThreatMap</summary>

![Endpoint-focused attack surface graph](docs/images/threatmap.png)

</details>

## How it works

```mermaid
flowchart LR
    A[Local web app] --> B[Crawler & passive checks]
    B --> C[ThreatVerify]
    C --> D[Map / Chain / Fix]
    D --> E[SQLite history & ThreatTrack]
    E --> F[Dashboard & reports]
```

## Quick start — Windows

Requires Python 3.13 and Node.js 22.12+.

```powershell
git clone https://github.com/Amritasahu04/ThreatLens--Web-Application-Vulnerability-Scanner.git
cd ThreatLens--Web-Application-Vulnerability-Scanner
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
cd frontend
npm ci
cd ..
.\scripts\start.ps1
```

Open **http://127.0.0.1:5173**, select **New Scan**, and assess `http://127.0.0.1:8001/` after confirming permission.

## Built with

Python · FastAPI · HTTPX · Beautiful Soup · SQLite · React · Vite · Cytoscape.js · ReportLab · pytest

## More

[Usage & testing](docs/USAGE.md) · [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md)

> **Scope:** local, explicitly authorized applications only. Passive observations and correlations are not proof of exploitation. Not intended for public deployment.
