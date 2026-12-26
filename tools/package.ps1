# Сборка поставки MK MG: dist\mkmg-<версия>\{wheel, install.sh, uninstall.sh, verify.sh, *.service}.
# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File tools\package.ps1
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root
$version = (Select-String -Path pyproject.toml -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$out = Join-Path $root "dist\mkmg-$version"
if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Force $out | Out-Null
uv build -q --wheel --out-dir $out
Copy-Item scripts\install.sh, scripts\install-menu.sh, scripts\install-libs.sh, scripts\mkmg-menu.sh, scripts\uninstall.sh, scripts\verify.sh, scripts\verify_part.py, scripts\verify-access.sh, scripts\verify-direct.sh, scripts\failtest.sh, scripts\loadtest.sh, deploy\systemd\*.service, deploy\systemd\*.timer, deploy\systemd\*.path, deploy\systemd\*.socket, deploy\checks\*.conf, deploy\selinux\mkmg.te $out
Copy-Item install.sh "$out\get.sh"  # меню шлюза скачивает им обновление
New-Item -ItemType Directory -Force "$out\testdata" | Out-Null
Copy-Item testdata\eml\*.eml "$out\testdata"
Get-ChildItem $out | Select-Object Name, Length
