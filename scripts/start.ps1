$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
$frontend = Join-Path $root 'frontend'
if (-not (Test-Path $python)) { throw 'Create .venv and install requirements first.' }
if (-not (Test-Path (Join-Path $frontend 'node_modules\.bin\vite.cmd'))) { throw 'Run npm ci in frontend first.' }
foreach ($port in @(8000,8001,5173)) {
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) { throw "Port $port is already in use. Stop the existing server first." }
}
Start-Process -FilePath $python -WorkingDirectory $root -ArgumentList '-m uvicorn backend.dashboard_app:app --host 127.0.0.1 --port 8000'
Start-Process -FilePath $python -WorkingDirectory $root -ArgumentList '-m uvicorn tests.demo_app:app --host 127.0.0.1 --port 8001'
Start-Process -FilePath 'cmd.exe' -WorkingDirectory $frontend -ArgumentList '/k npm run dev'
Write-Host 'Open http://127.0.0.1:5173 when all three servers are ready.'
Write-Host 'Close the three server windows to stop ThreatLens.'
