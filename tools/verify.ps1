# Гейт проверки MK MG: ruff + pytest в локальном venv (.venv, Python 3.12 через uv).
# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1 [-Setup]
param([switch]$Setup)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'
if ($Setup -or -not (Test-Path $py)) {
    uv venv -q --python 3.12 .venv
    uv pip install -q --python $py -e '.[dev]'
    uv pip install -q --python $py -r src/gw/locks/run.txt  # the versions that are shipped
}
& $py -m ruff check src tests
if ($LASTEXITCODE -ne 0) { Write-Output 'VERIFY: FAIL (ruff)'; exit 1 }
& $py -m pytest -q
if ($LASTEXITCODE -ne 0) { Write-Output 'VERIFY: FAIL (pytest)'; exit 1 }
Write-Output 'VERIFY: OK'
