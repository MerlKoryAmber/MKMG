# Гейт проверки MK MG: ruff + pytest в локальном venv (.venv, Python 3.12 через uv).
# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File tools\verify.ps1 [-Setup] [-Changed]
# -Changed: только тесты затронутого (CLAUDE.md §4); общие части — всё равно все тесты.
param([switch]$Setup, [switch]$Changed)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'
if ($Setup -or -not (Test-Path $py)) {
    uv venv -q --python 3.12 .venv
    uv pip install -q --python $py -e '.[dev]'
    uv pip install -q --python $py -r src/gw/locks/run.txt  # the versions that are shipped
}
& $py -m ruff check src tests tools/run_tests.py scripts/verify_part.py
if ($LASTEXITCODE -ne 0) { Write-Output 'VERIFY: FAIL (ruff)'; exit 1 }
$which = @(if ($Changed) { '--changed' })
& $py -X utf8 tools/run_tests.py @which
if ($LASTEXITCODE -ne 0) { Write-Output 'VERIFY: FAIL (pytest)'; exit 1 }
Write-Output 'VERIFY: OK'
