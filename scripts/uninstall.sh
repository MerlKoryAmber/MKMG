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

# Postfix first: with our filter gone it must not keep accepting mail it cannot hand on.
# The postfix package and its queue stay (queued mail is never deleted here).
if systemctl is-active --quiet postfix; then systemctl disable --now postfix >/dev/null 2>&1 || true; log "postfix stopped"; fi
systemctl disable --now mkmg-freshclam.timer mkmg-quarantine.timer mkmg-qreport.timer mkmg-backup.timer mkmg-metrics.timer mkmg-rejects.timer mkmg-report.timer mkmg-senders.timer mkmg-spamrules.timer mkmg-root.path >/dev/null 2>&1 || true
rm -f /etc/systemd/system/mkmg-freshclam.timer /etc/systemd/system/mkmg-quarantine.timer /etc/systemd/system/mkmg-qreport.timer /etc/systemd/system/mkmg-backup.timer /etc/systemd/system/mkmg-metrics.timer /etc/systemd/system/mkmg-rejects.timer /etc/systemd/system/mkmg-report.timer /etc/systemd/system/mkmg-senders.timer /etc/systemd/system/mkmg-spamrules.timer /etc/systemd/system/mkmg-root.path
# a network change nobody confirmed goes back while our program is still here
if [[ -e /etc/mkmg/net/pending.json ]]; then
  /opt/mkmg/current/venv/bin/mkmg net revert || { log "the network change is not returned, nothing more is removed"; exit 1; }
fi
systemctl disable --now mkmg-net.path >/dev/null 2>&1 || true
systemctl stop mkmg-console-port.timer >/dev/null 2>&1 || true
if grep -q '"phase": "pending"' /etc/mkmg/net/console.json 2>/dev/null; then  # the new port of the console stays
  /opt/mkmg/current/venv/bin/mkmg console-port set "$(sed -n 's/^MKMG_CONSOLE_PORT=//p' /etc/mkmg/mkmg.env | tail -1)" >/dev/null 2>&1 \
    || rm -f /etc/mkmg/net/console.json
fi
rm -f /etc/systemd/system/mkmg-net.path
systemctl disable --now mkmg-terminal.socket >/dev/null 2>&1 || true
systemctl disable --now mkmg-preview.socket >/dev/null 2>&1 || true
systemctl stop 'mkmg-preview@*.service' >/dev/null 2>&1 || true
rm -f /etc/systemd/system/mkmg-preview.socket /etc/systemd/system/mkmg-preview@.service
systemctl stop 'mkmg-terminal@*.service' >/dev/null 2>&1 || true  # open windows of the server console
rm -f /etc/systemd/system/mkmg-terminal.socket /etc/systemd/system/mkmg-terminal@.service
# a running change of the spam rules ends first: cut short, it would leave SpamAssassin without its rules
flock -w 300 /run/mkmg-spamrules.lock true 2>/dev/null || true
/opt/mkmg/current/venv/bin/mkmg spamrules recover --files-only 2>/dev/null || true
rm -f /etc/mail/spamassassin/mkmg.cf
systemctl disable --now spamassassin >/dev/null 2>&1 || true  # installed for MK MG; the package stays
for u in mkmg-syslog mkmg-console mkmg-root mkmg-web mkmg-policy mkmg-test-sink mkmg-unbound mkmg-clamd mkmg-freshclam mkmg-quarantine mkmg-qreport mkmg-backup mkmg-metrics mkmg-rejects mkmg-report mkmg-senders mkmg-spamrules mkmg-spamrules-recover mkmg-net-recover mkmg-net mkmg-spamd-kam; do
  systemctl disable --now "$u" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$u.service"
done
rm -rf /etc/mail/spamassassin/mkmg-kam /var/lib/spamassassin/mkmg  # KAM rules and previous versions (ADR-0022)
if [[ -f /etc/mkmg/sa-update-timer-masked ]]; then  # masked by install.sh: the package updates its rules again
  systemctl unmask sa-update.timer >/dev/null 2>&1 || true
  if [[ "$(cat /etc/mkmg/sa-update-timer-masked)" == enabled ]]; then systemctl enable --now sa-update.timer >/dev/null 2>&1 || true; fi
  rm -f /etc/mkmg/sa-update-timer-masked
fi
systemctl daemon-reload
if [[ -f /etc/mkmg/firewall-ports ]]; then  # only ports that install.sh --open-firewall added
  if systemctl is-active --quiet firewalld; then
    for p in $(cat /etc/mkmg/firewall-ports); do
      firewall-cmd -q --remove-port="$p" 2>/dev/null || true
      firewall-cmd -q --permanent --remove-port="$p" 2>/dev/null || true
    done
    if [[ -f /etc/mkmg/firewall-learn-port ]]; then  # the learning ports mkmg postfix apply opened
      for p in $(cat /etc/mkmg/firewall-learn-port); do
        firewall-cmd -q --remove-port="$p" 2>/dev/null || true
        firewall-cmd -q --permanent --remove-port="$p" 2>/dev/null || true
      done
      rm -f /etc/mkmg/firewall-learn-port
    fi
    rm -f /etc/mkmg/firewall-ports; log "firewalld: removed the ports install.sh opened"
  else
    echo "WARNING: firewalld is not running; permanent ports $(cat /etc/mkmg/firewall-ports) stay open." >&2
  fi
fi
if [[ -f /etc/mkmg/selinux-ports ]] && command -v semanage >/dev/null; then  # port labels postfix apply added
  for p in $(cat /etc/mkmg/selinux-ports); do semanage port -d -t smtp_port_t -p tcp "$p" 2>/dev/null || true; done
  rm -f /etc/mkmg/selinux-ports
fi
if [[ -f /etc/mkmg/selinux-dns-port ]] && command -v semanage >/dev/null; then  # the resolver's port, labelled by install.sh
  semanage port -d -t dns_port_t -p tcp 5353 2>/dev/null || true
  rm -f /etc/mkmg/selinux-dns-port
fi
rm -rf /opt/mkmg
if grep -qs '^# MK MG: made by install.sh' /usr/bin/mkmg; then rm -f /usr/bin/mkmg; fi
[[ -L /usr/local/bin/mkmg && ! -e /usr/local/bin/mkmg ]] && rm -f /usr/local/bin/mkmg
log "services and /opt/mkmg removed; postfix package, its config and queue are kept"

if ((PURGE)); then
  if [[ -f /etc/mkmg/firewall-ports ]]; then
    echo "WARNING: firewalld ports $(cat /etc/mkmg/firewall-ports) are still open (firewalld was not running)." >&2
    echo "         Start firewalld and run uninstall.sh --purge again; nothing else was purged." >&2
    exit 1
  fi
  if systemctl is-active --quiet postgresql; then
    (cd / && runuser -u postgres -- dropdb --if-exists mkmg && runuser -u postgres -- dropuser --if-exists mkmg)
    log "database and role dropped"
  else
    echo "WARNING: postgresql is not running — database and role mkmg were NOT dropped." >&2
    echo "         Start postgresql and run uninstall.sh --purge again. Data, config and user are kept." >&2
    exit 1
  fi
  rm -rf /var/lib/mkmg /etc/mkmg /var/lib/mkmg-sink
  if command -v semodule >/dev/null; then  # SELinux module and file context (stage 8)
    # not there when SELinux is off: the removal goes on
    semanage fcontext -d '/var/lib/mkmg(/.*)?' >/dev/null 2>&1 || true; semodule -r mkmg >/dev/null 2>&1 || true
  fi
  if id mkmg >/dev/null 2>&1; then userdel mkmg; fi
  log "data, config and user removed"
fi
