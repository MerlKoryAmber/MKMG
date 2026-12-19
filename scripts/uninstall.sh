#!/usr/bin/env bash
# MK MG uninstall. Removes only what install.sh created.
#
#   uninstall.sh            — stop and remove the service and /opt/mkmg; keep data, config, database
#   uninstall.sh --purge    — also drop database and role, /var/lib/mkmg, /etc/mkmg, user mkmg
#
# PostgreSQL itself (package and cluster) stays: other software on a shared host may use it.
set -euo pipefail
PURGE=0
[[ "${1:-}" == "--purge" ]] && PURGE=1
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
log() { echo "[mkmg-uninstall] $*"; }

if systemctl list-unit-files mkmg-web.service >/dev/null 2>&1; then
  systemctl disable --now mkmg-web >/dev/null 2>&1 || true
fi
rm -f /etc/systemd/system/mkmg-web.service
systemctl daemon-reload
rm -rf /opt/mkmg
log "service and /opt/mkmg removed"

if ((PURGE)); then
  if systemctl is-active --quiet postgresql; then
    (cd / && runuser -u postgres -- dropdb --if-exists mkmg && runuser -u postgres -- dropuser --if-exists mkmg)
    log "database and role dropped"
  else
    echo "WARNING: postgresql is not running — database and role mkmg were NOT dropped." >&2
    echo "         Start postgresql and run: runuser -u postgres -- dropdb mkmg; runuser -u postgres -- dropuser mkmg" >&2
  fi
  rm -rf /var/lib/mkmg /etc/mkmg
  id mkmg >/dev/null 2>&1 && userdel mkmg
  log "data, config and user removed"
fi
