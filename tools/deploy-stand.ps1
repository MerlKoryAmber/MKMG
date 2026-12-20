# Выкладка MK MG на стенд (`ssh stand`): сборка → копирование в /root/mkmg-deploy/<версия> → install.sh
# → проверка соседей (LinuxOps.Web, MK FW, nginx, cockpit, SSH) — PLAN.md §1.2 п. 9.
# Запуск: powershell -NoProfile -ExecutionPolicy Bypass -File tools\deploy-stand.ps1
# Стенд всегда с тестовым приёмником (--test-sink): наружу почта не уходит (PLAN.md §1.2).
# Доп. ключи install.sh: -InstallArgs '--dev-passwordless on' (сохраняется в mkmg.env между выкладками).
param([string]$InstallArgs = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
& (Join-Path $PSScriptRoot 'package.ps1') | Out-Null
$version = (Select-String -Path (Join-Path $root 'pyproject.toml') -Pattern '^version\s*=\s*"([^"]+)"').Matches[0].Groups[1].Value
$dist = Join-Path $root "dist\mkmg-$version"
$remote = "/root/mkmg-deploy/$version"
ssh -o BatchMode=yes stand "rm -rf $remote && mkdir -p $remote"
scp -q -r -o BatchMode=yes "$dist\*" "stand:$remote/"
$wheel = (Get-ChildItem $dist -Filter *.whl).Name
ssh -o BatchMode=yes stand "sed -i 's/\r$//' $remote/*.sh && bash $remote/install.sh --wheel $remote/$wheel --test-sink --open-firewall $InstallArgs"
if ($LASTEXITCODE -ne 0) { Write-Output 'DEPLOY: FAIL (install)'; exit 1 }
$neighbours = @'
set -u
fail=0
for u in sshd nginx linuxops-web mkfw-server mkfw-agent guacd; do
  s=$(systemctl is-active $u); echo "$u: $s"; [ "$s" = active ] || fail=1
done
for p in 22 80 443 8443 8444 9090; do ss -Hltn "sport = :$p" | grep -q . && echo "port $p: listen" || { echo "port $p: DOWN"; fail=1; }; done
curl -sk -o /dev/null -w 'mkfw health: %{http_code}\n' https://127.0.0.1:8443/health
curl -s -o /dev/null -w 'linuxops-web: %{http_code}\n' http://127.0.0.1:5080/
exit $fail
'@
$OutputEncoding = New-Object System.Text.UTF8Encoding $false  # no BOM for the remote bash
$neighbours | ssh -o BatchMode=yes stand "tr -d '\r' | sed '1s/^\xEF\xBB\xBF//' | bash -s"
if ($LASTEXITCODE -ne 0) { Write-Output 'DEPLOY: NEIGHBOURS CHECK FAILED'; exit 1 }
Write-Output "DEPLOY: OK $version"
