# Локальная копия graphify внутри репо (tools\.cache, вне git) — для песочницы Cursor,
# которая не видит %APPDATA%\uv. Нужен uv в PATH. Повторный запуск безопасен.
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$env:UV_PYTHON_INSTALL_DIR = Join-Path $root '.cache\python'
uv python install -q 3.12
$base = Get-ChildItem $env:UV_PYTHON_INSTALL_DIR -Recurse -Filter python.exe | Select-Object -First 1 -ExpandProperty FullName
$venv = Join-Path $root '.cache\graphify-venv'
if (-not (Test-Path (Join-Path $venv 'Scripts\python.exe'))) { uv venv -q --python $base $venv }
uv pip install -q --python (Join-Path $venv 'Scripts\python.exe') graphifyy==0.9.58
Write-Output "graphify готов: $venv"
