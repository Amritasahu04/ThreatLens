# Usage & validation

## Run manually

From the repository root, with Python dependencies installed in `.venv`, open three terminals:

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.dashboard_app:app --host 127.0.0.1 --port 8000
```

```powershell
.\.venv\Scripts\python.exe -m uvicorn tests.demo_app:app --host 127.0.0.1 --port 8001
```

```powershell
cd frontend
npm run dev
```

Open http://127.0.0.1:5173. API docs: http://127.0.0.1:8000/docs.

Select a completed assessment in the dashboard to inspect findings, graph relationships, verification, correlations, history and prioritized fixes. Export executive/technical PDFs or JSON, CSV and SARIF from Overview. Reports may contain sensitive evidence.

## CLI

From the root with the virtual environment active and the demo running:

```powershell
python -m backend.cli scan http://127.0.0.1:8001/ --authorized --crawl
python -m backend.cli history http://127.0.0.1:8001/
python -m backend.cli trends http://127.0.0.1:8001/
python -m backend.reporting.gate reports/assessment.json --threshold high
```

For the gate, first save an exported JSON assessment at the specified path. Exit codes: 0 pass, 1 threshold met, 2 incomplete/invalid report. A pass is not a security guarantee.

## Tests and benchmarks

For the full test suite, stop the dashboard backend and start `backend.main:app` on port 8000; keep the demo on port 8001. Then run:

```powershell
python -m pytest tests/ -v --tb=short
python -m backend.benchmarking.run
python -m pip check
```

The synthetic detection benchmark measures precision, recall and false-positive rate on labelled fixtures, not real-world exploit coverage. Record actual results before publishing any numerical claims.

```powershell
cd frontend
npm run build
npm audit
```

Python dependency auditing: install `pip-audit` in the virtual environment, then run `python -m pip_audit`. GitHub Actions validates backend tests and frontend builds; inspect the actual run before release.

## Boundaries

Loopback literals only; passive checks; no form submission; bounded crawl and request budgets. Keep all services on loopback, use one backend worker, and avoid public tunnels. Browser-origin safeguards are not authentication. No guarantee of finding all vulnerabilities.
