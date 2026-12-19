# Обёртка graphify для агентов (Cursor, Claude Code).
# Обход: exe-трамплин uv (~/.local/bin/graphify.exe) в песочнице Cursor падает с
# «uv trampoline failed to canonicalize script path». Python из окружения инструмента работает.
# Пример: powershell -NoProfile -ExecutionPolicy Bypass -File tools\graphify.ps1 query "что ищу"
$ErrorActionPreference = 'Stop'
$candidates = @(
    (Join-Path $PSScriptRoot '.cache\graphify-venv\Scripts\python.exe'),
    (Join-Path $env:APPDATA 'uv\tools\graphifyy\Scripts\python.exe'),
    (Join-Path $env:APPDATA 'uv\tools\graphify\Scripts\python.exe')
)
$py = $candidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if ($py) {
    & $py -m graphify @args
    exit $LASTEXITCODE
}
$exe = Get-Command graphify -ErrorAction SilentlyContinue
if ($exe) {
    & $exe.Source @args
    exit $LASTEXITCODE
}
Write-Error 'graphify не найден. Локальная копия для песочницы Cursor: tools\graphify-setup.ps1. Сообщите человеку.'
exit 1
