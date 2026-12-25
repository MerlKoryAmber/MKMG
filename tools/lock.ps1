# Списки библиотек с точными версиями и контрольными суммами: src/gw/locks/{run,build}.txt. По ним install.sh ставит шлюз первый раз; обновление берёт самые новые (ADR-0049).
# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File tools\lock.ps1            после правки pyproject.toml
#         powershell -NoProfile -ExecutionPolicy Bypass -File tools\lock.ps1 -Upgrade   взять новые версии
# После -Upgrade: обновить .venv (uv pip install -r src/gw/locks/run.txt), прогнать тесты и гейт.
param([switch]$Upgrade)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$locks = 'src/gw/locks'
New-Item -ItemType Directory -Force $locks | Out-Null
$common = @('--generate-hashes', '--universal', '--python-version', '3.12', '--no-header', '--no-annotate', '-q')
if ($Upgrade) { $common += '--upgrade' }
uv pip compile pyproject.toml @common -o "$locks/run.txt"
if ($LASTEXITCODE -ne 0) { exit 1 }
"hatchling>=1.25`nsetuptools>=70`nwheel" | uv pip compile - @common -o "$locks/build.txt"
if ($LASTEXITCODE -ne 0) { exit 1 }
Get-ChildItem $locks | Select-Object Name, Length
