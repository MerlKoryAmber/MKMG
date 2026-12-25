#!/usr/bin/env bash
# MK MG install / update — AlmaLinux 10, no containers. Idempotent: safe to run again.
# Every distinct wheel gets its own release dir <version>-<sha12>; the running release is never touched
# until the new one passes /health, so a bad wheel (even with the same version) can always roll back.
#
#   install.sh          in a terminal: a menu with questions (scripts/install-menu.sh); otherwise: install or update
#                       with what the host has already
# The package is found by itself: a wheel next to this file, or it is built from the repository this file is in.
# An update also takes the newest Python libraries the package allows (scripts/install-libs.sh).
# For unattended use only: --unattended, --listed-libraries (an update with the checked list, for the lab), --test-sink, --open-firewall, --dev-passwordless on|off, --wheel FILE (another package).
#
# Stage 1b scope (PLAN.md §8): PostgreSQL + schema, mkmg-web (/health on 127.0.0.1), mkmg-policy
# (127.0.0.1:10040), Postfix on 25 (inbound) and 26 (outbound; both are settings) configured by `mkmg postfix apply`.
# Stage 2 checks: mkmg-unbound (127.0.0.1:5353), mkmg-clamd (127.0.0.1:3310), spamassassin (127.0.0.1:783),
# mkmg-freshclam.timer (signatures from av.update_mirror); configured by `mkmg checks apply`.
# Stages 3–4: rules (starter set imported when the rule table is empty), quarantine in
# /var/lib/mkmg/quarantine encrypted with /etc/mkmg/mail.key, mkmg-quarantine.timer (expiry), mkmg-qreport.timer (letters to mailbox owners, ADR-0040).
# --test-sink: lab only — smtp-sink on 127.0.0.1:2526 (mkmg-test-sink.service), mail is stored, not sent.
# Stage 5: console mkmg-console on HTTPS 8006 (self-signed until replaced), root tasks via mkmg-root.path.
# --open-firewall: add the mail ports and the console port to firewalld (runtime + permanent, --add-port, never --reload).
# Without it firewalld is not touched.
# --dev-passwordless on|off: LAB ONLY — console sign-in without a password (buttons "Sign in as …", red banner,
# every such sign-in audited). Kept in /etc/mkmg/mkmg.env across updates; off by default.
# Shared host rules (PLAN.md §1.2 п. 9): only our own packages, users, dirs and unit; no reloads.
set -euo pipefail

WHEEL=""
TEST_SINK=0
OPEN_FW=0
LISTED=0
ASKED=0
DEV_PWLESS=""
UNATTENDED=$#
MENU=0; [[ $# -eq 0 && -t 0 ]] && MENU=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wheel) WHEEL="${2:?}"; shift 2 ;;
    --test-sink) TEST_SINK=1; shift ;;
    --open-firewall) OPEN_FW=1; shift ;;
    --dev-passwordless) DEV_PWLESS="${2:?on|off}"; [[ "$DEV_PWLESS" =~ ^(on|off)$ ]] || { echo "--dev-passwordless on|off" >&2; exit 2; }; shift 2 ;;
    --listed-libraries) LISTED=1; shift ;;
    --update) ASKED=1; [[ ! -t 0 ]] || MENU=1; shift ;;  # chosen in the menu of the gateway: no more questions
    --unattended) shift ;;
    -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -z "$WHEEL" || -f "$WHEEL" ]] || { echo "no such file: $WHEEL" >&2; exit 2; }
grep -q 'release 10' /etc/almalinux-release 2>/dev/null || { echo "Нужна AlmaLinux 10 / AlmaLinux 10 is needed" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
[[ -z "$WHEEL" ]] || WHEEL="$(cd "$(dirname "$WHEEL")" && pwd)/$(basename "$WHEEL")"
if [[ -z "$WHEEL" ]]; then  # the newest package next to this file; none: built below from the repository
  WHEEL="$(ls -1t "$HERE"/mkmg-*.whl 2>/dev/null | head -1 || true)"
  [[ -n "$WHEEL" || -f "$HERE/../pyproject.toml" ]] || { echo "no mkmg-*.whl next to install.sh and no repository around it" >&2; exit 2; }
fi
# shellcheck source=scripts/install-menu.sh
source "$HERE/install-menu.sh"
UI_OUT=1; LOG=/var/log/mkmg-install.log; BUILD="" BACK=0
GET=""
for c in "$HERE/get.sh" "$HERE/../install.sh"; do [[ -f "$c" ]] && { GET="$c"; break; }; done
[[ -n "$GET" && -f "$HERE/mkmg-menu.sh" ]] || { echo "get.sh or mkmg-menu.sh missing next to install.sh" >&2; exit 2; }
if ((ASKED)); then
  [[ -x "$MKMG" && ! -e "$UNFINISHED" ]] || { echo "Шлюз не установлен / The gateway is not installed" >&2; exit 2; }
  UPDATE=1; UI="$(cat "$LANG_FILE" 2>/dev/null || true)"; [[ "$UI" == ru ]] || UI=en
elif ((MENU)); then menu
elif ((!UNATTENDED)) && [[ ! -x "$MKMG" ]]; then  # a new gateway is never made without the questions
  echo "Запустите установку в терминале, она задаст вопросы / Run it in a terminal, it asks questions" >&2; exit 2
fi
FRESH=0; [[ -x "$MKMG" && ! -e "$UNFINISHED" ]] && ((!LISTED)) && FRESH=1
systemctl is-enabled --quiet mkmg-test-sink 2>/dev/null && TEST_SINK=1  # a lab stays a lab after an update
cd /  # runuser to postgres/mkmg must not start in /root
umask 022
PREFIX=/opt/mkmg
ENVFILE=/etc/mkmg/mkmg.env
# Unit files sit next to install.sh in dist/, or in deploy/systemd/ of a git checkout.
# Resolve them before changing anything, so a missing file cannot leave a half-done install.
UNITS=(mkmg-web mkmg-policy mkmg-console mkmg-syslog)
((TEST_SINK)) && UNITS+=(mkmg-test-sink)
UNIT_DIR=""
for c in "$HERE" "$HERE/../deploy/systemd"; do [[ -f "$c/mkmg-web.service" ]] && { UNIT_DIR="$c"; break; }; done
[[ -n "$UNIT_DIR" ]] || { echo "unit files not found next to install.sh or in ../deploy/systemd" >&2; exit 2; }
for u in "${UNITS[@]}" mkmg-unbound mkmg-clamd mkmg-freshclam mkmg-quarantine mkmg-qreport mkmg-root mkmg-backup mkmg-metrics mkmg-rejects mkmg-report mkmg-senders mkmg-spamd-kam mkmg-spamrules mkmg-spamrules-recover mkmg-net-recover mkmg-net mkmg-terminal@ mkmg-preview@; do
  [[ -f "$UNIT_DIR/$u.service" ]] || { echo "$u.service missing in $UNIT_DIR" >&2; exit 2; }
done
CONF_DIR=""
for c in "$HERE" "$HERE/../deploy/checks"; do [[ -f "$c/clamd.conf" ]] && { CONF_DIR="$c"; break; }; done
[[ -n "$CONF_DIR" ]] || { echo "clamd.conf not found next to install.sh or in ../deploy/checks" >&2; exit 2; }
log() { echo "[mkmg-install] $*"; }
STEP=0
step() {  # one line a person understands; the details go to the log
  STEP=$((STEP + 1))
  if ((MENU)); then printf '[%s/6] %s\n' "$STEP" "$(t "$1" "$2")" >&"$UI_OUT"; fi
}
finish() {
  local rc=$?
  [[ -z "$BUILD" ]] || rm -rf "$BUILD"
  if ((MENU && rc)); then
    { wrong "Не получилось. Последние строки журнала $LOG:" "It did not work. The last lines of the log $LOG:"; tail -n 15 "$LOG" | sed 's/^/  /'
      if ((BACK)); then say "Шлюз с обновлением не запустился. Возвращён прежний, он работает." "The gateway did not start with the update. The previous one is back and works."; fi
      hint "Причину можно исправить и запустить установку ещё раз: сделанное не повредится." "Correct the cause and run the installation again: what is done stays."; } >&"$UI_OUT"
  fi
  exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP
if ((MENU)); then
  ( umask 077; : > "$LOG" )
  exec {UI_OUT}>&1 >>"$LOG" 2>&1 </dev/null
  if ((!UPDATE)); then install -d -m 750 /etc/mkmg; : > "$UNFINISHED"; fi
fi

# --- web port must be free or already ours --------------------------------------------------------
PORT=8600
if [[ -f "$ENVFILE" ]]; then PORT="$(sed -n 's/^MKMG_WEB_PORT=//p' "$ENVFILE" | tail -1)"; PORT="${PORT:-8600}"; fi
if ss -Hltn "sport = :$PORT" | grep -q . && ! systemctl is-active --quiet mkmg-web; then
  echo "port $PORT is busy and not by mkmg-web — refusing to continue" >&2; exit 1
fi
CONSOLE_PORT=8006
if [[ -f "$ENVFILE" ]]; then c="$(sed -n 's/^MKMG_CONSOLE_PORT=//p' "$ENVFILE" | tail -1)"; CONSOLE_PORT="${c:-8006}"; fi
if ss -Hltn "sport = :$CONSOLE_PORT" | grep -q . && ! systemctl is-active --quiet mkmg-console; then
  echo "port $CONSOLE_PORT is busy and not by mkmg-console — refusing to continue" >&2; exit 1
fi
if ss -Hltn "sport = :10040" | grep -q . && ! systemctl is-active --quiet mkmg-policy; then
  echo "port 10040 is busy and not by mkmg-policy — refusing to continue" >&2; exit 1
fi
for pu in 5353:mkmg-unbound 3310:mkmg-clamd 783:spamassassin 10027:mkmg-spamd-kam; do
  if ss -Hltn "sport = :${pu%%:*}" | grep -q . && ! systemctl is-active --quiet "${pu##*:}"; then
    echo "port ${pu%%:*} is busy and not by ${pu##*:} — refusing to continue" >&2; exit 1
  fi
done
mail_port() {  # setting of the installed version; the default before the first install and without the database
  local v; v="$("$PREFIX/current/venv/bin/mkmg" settings get "$1" 2>/dev/null)" || v=""
  [[ "$v" =~ ^[0-9]+$ ]] && echo "$v" || echo "$2"
}
PORT_IN="$(mail_port mail.port_in 25)"; PORT_OUT="$(mail_port mail.port_out 26)"
for p in "$PORT_IN" "$PORT_OUT"; do  # an MTA other than our Postfix on the mail ports: stop, do not fight over them
  if ss -Hltn "sport = :$p" | grep -q . && ! systemctl is-active --quiet postfix; then
    echo "port $p is busy and not by postfix — refusing to continue" >&2; exit 1
  fi
done
if ((TEST_SINK)) && ss -Hltn "sport = :2526" | grep -q . && ! systemctl is-active --quiet mkmg-test-sink; then
  echo "port 2526 is busy and not by mkmg-test-sink — refusing to continue" >&2; exit 1
fi

step "Системные пакеты" "System packages"
# --- packages: install only what is missing, never upgrade others ---------------------------------
need=()
for p in postgresql-server python3 python3-pip postfix postfix-lmdb openssl spamassassin clamd clamav-data clamav-update unbound libarchive poppler-utils \
         google-noto-sans-vf-fonts checkpolicy policycoreutils-python-utils; do rpm -q "$p" >/dev/null 2>&1 || need+=("$p"); done
if ((${#need[@]})); then
  # SpamAssassin and ClamAV come from EPEL, which a fresh AlmaLinux does not have
  rpm -q epel-release >/dev/null 2>&1 || { log "repository EPEL"; dnf -y -q install epel-release; }
  log "dnf install ${need[*]}"; dnf -y -q install "${need[@]}"
fi

# --- the package of the gateway itself ----------------------------------------------------------------
if [[ -z "$WHEEL" ]]; then
  log "build the package from $(cd "$HERE/.." && pwd)"
  BUILD="$(mktemp -d /var/tmp/mkmg-build.XXXXXX)"
  python3 -m venv "$BUILD/venv"
  "$BUILD/venv/bin/pip" install -q --no-cache-dir --disable-pip-version-check --only-binary :all: --require-hashes -r "$HERE/../src/gw/locks/build.txt"
  "$BUILD/venv/bin/pip" wheel -q --no-cache-dir --disable-pip-version-check --no-build-isolation --no-deps -w "$BUILD/out" "$HERE/.."
  WHEEL="$(ls "$BUILD"/out/mkmg-*.whl)"
fi
VERSION="$(basename "$WHEEL" | sed -E 's/^mkmg-([^-]+)-.*/\1/')"
WHEEL_SHA="$(sha256sum "$WHEEL" | cut -d" " -f1)"
# shellcheck source=scripts/install-libs.sh
source "$HERE/install-libs.sh"

step "База данных" "Database"
# --- PostgreSQL ----------------------------------------------------------------------------------
if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then log "initdb"; postgresql-setup --initdb >/dev/null; fi
systemctl enable --now postgresql >/dev/null 2>&1
for _ in $(seq 1 30); do runuser -u postgres -- psql -qtAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done

# --- system user and directories -----------------------------------------------------------------
id mkmg >/dev/null 2>&1 || { log "user mkmg"; useradd --system --home-dir /var/lib/mkmg --shell /sbin/nologin mkmg; }
install -d -o mkmg -g mkmg -m 700 /var/lib/mkmg
install -d -o root -g mkmg -m 750 /etc/mkmg
install -d -o root -g mkmg -m 750 /etc/mkmg/net  # an unconfirmed network change (ADR-0029)
install -d -m 755 "$PREFIX" "$PREFIX/releases"

# --- SELinux (stage 8, ADR-0016): own type for /var/lib/mkmg; the host mode is never changed ---------
TE=""; for c in "$HERE/mkmg.te" "$HERE/../deploy/selinux/mkmg.te"; do [[ -f "$c" ]] && { TE="$c"; break; }; done
if command -v selinuxenabled >/dev/null && selinuxenabled; then
  [[ -n "$TE" ]] || { echo "mkmg.te missing next to install.sh" >&2; exit 2; }
  SEL_TMP=$(mktemp -d)
  checkmodule -M -m -o "$SEL_TMP/mkmg.mod" "$TE" >/dev/null && semodule_package -o "$SEL_TMP/mkmg.pp" -m "$SEL_TMP/mkmg.mod" \
    && semodule -i "$SEL_TMP/mkmg.pp" || { rm -rf "$SEL_TMP"; echo "SELinux module mkmg not installed" >&2; exit 1; }
  rm -rf "$SEL_TMP"
  semanage fcontext -a -t mkmg_var_lib_t '/var/lib/mkmg(/.*)?' 2>/dev/null \
    || semanage fcontext -m -t mkmg_var_lib_t '/var/lib/mkmg(/.*)?'
  restorecon -R /var/lib/mkmg
  # our Unbound (named_t) may listen on DNS ports only: 5353/tcp has no type of its own in the policy, and an
  # enforcing host refuses the port. A label given by somebody else is left alone; uninstall removes only ours.
  dns_type="$(semanage port -l | awk '$2 == "tcp" { for (i = 3; i <= NF; i++) { p = $i; sub(",", "", p); if (p == "5353") print $1 } }' | head -1)"
  if [[ -z "$dns_type" ]]; then
    semanage port -a -t dns_port_t -p tcp 5353 || { echo "SELinux: port 5353/tcp not labelled" >&2; exit 1; }
    echo 5353 > /etc/mkmg/selinux-dns-port
  elif [[ "$dns_type" != dns_port_t ]]; then
    echo "WARNING: SELinux: port 5353/tcp belongs to $dns_type; mkmg-unbound may not start" >&2
  fi
  log "SELinux: module mkmg, /var/lib/mkmg = $(stat -c %C /var/lib/mkmg | cut -d: -f3) (mode $(getenforce), unchanged)"
fi

# --- database role and db (peer auth over the local socket: no password) --------------------------
if [[ "$(runuser -u postgres -- psql -qtAc "select 1 from pg_roles where rolname='mkmg'")" != "1" ]]; then
  log "db role mkmg"; runuser -u postgres -- createuser mkmg
fi
if [[ "$(runuser -u postgres -- psql -qtAc "select 1 from pg_database where datname='mkmg'")" != "1" ]]; then
  log "database mkmg"; runuser -u postgres -- createdb -O mkmg mkmg
fi

# --- bootstrap config (kept on update) -----------------------------------------------------------
if [[ ! -f "$ENVFILE" ]]; then
  log "write $ENVFILE"
  cat > "$ENVFILE" <<'EOF'
# MK MG bootstrap config: only what is needed before the database. Everything else: `mkmg settings`.
MKMG_DATABASE_URL=postgresql+psycopg://mkmg@/mkmg?host=/run/postgresql
MKMG_WEB_HOST=127.0.0.1
MKMG_WEB_PORT=8600
MKMG_DATA_DIR=/var/lib/mkmg
EOF
  chown root:mkmg "$ENVFILE"; chmod 640 "$ENVFILE"
fi
if [[ -n "$DEV_PWLESS" ]]; then
  sed -i '/^MKMG_DEV_PASSWORDLESS=/d' "$ENVFILE"
  [[ "$DEV_PWLESS" == on ]] && echo "MKMG_DEV_PASSWORDLESS=on" >> "$ENVFILE"
  log "console sign-in without a password: $DEV_PWLESS"
fi
grep -q '^MKMG_DEV_PASSWORDLESS=on' "$ENVFILE" && log "WARNING: console sign-in without a password is ON (lab only)"

# --- secrets and TLS (never in git; created empty / self-signed, replaced by the operator) ------
if [[ ! -f /etc/mkmg/ad.secret ]]; then
  log "create empty /etc/mkmg/ad.secret (AD service account password goes here)"
  install -m 640 -o root -g mkmg /dev/null /etc/mkmg/ad.secret
fi
[[ -f /etc/mkmg/mfa.secret ]] || install -m 640 -o root -g mkmg /dev/null /etc/mkmg/mfa.secret  # MK 2FA (ADR-0047), set in the console
# quarantine: key created once and never replaced (a new key makes existing quarantine files unreadable)
if [[ ! -s /etc/mkmg/mail.key ]]; then
  log "create /etc/mkmg/mail.key (quarantine encryption key; back it up together with /var/lib/mkmg)"
  ( umask 027; head -c 32 /dev/urandom > /etc/mkmg/mail.key )
fi
chown root:mkmg /etc/mkmg/mail.key; chmod 640 /etc/mkmg/mail.key
# DKIM keys (stage 6): created by `mkmg dkim keygen` / the console; the filter (group mkmg) reads them
install -d -o root -g mkmg -m 750 /etc/mkmg/dkim
install -d -o mkmg -g mkmg -m 700 /var/lib/mkmg/quarantine
# shadow model (stage 7, ADR-0015): written by mkmg model train (as the service user), read by the filter
install -d -o mkmg -g mkmg -m 755 /var/lib/mkmg/model
install -d -o root -g root -m 700 /etc/mkmg/tls
if [[ ! -f /etc/mkmg/tls/smtp.key ]]; then
  log "self-signed SMTP TLS certificate (replace with a real one before the pilot)"
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$(hostname)" \
    -keyout /etc/mkmg/tls/smtp.key -out /etc/mkmg/tls/smtp.crt >/dev/null 2>&1
  chmod 600 /etc/mkmg/tls/smtp.key; chmod 644 /etc/mkmg/tls/smtp.crt
fi
((TEST_SINK)) && install -d -o mkmg -g mkmg -m 750 /var/lib/mkmg-sink
# console (stage 5, ADR-0013): own HTTPS certificate (replace on the Certificates page), root request queue
install -d -o mkmg -g mkmg -m 700 /var/lib/mkmg/tls /var/lib/mkmg/tls-upload /var/lib/mkmg/requests /var/lib/mkmg/requests-net /var/lib/mkmg/requests-done
if [[ ! -s /var/lib/mkmg/tls/console.key ]]; then
  log "self-signed console certificate (replace in the console: Configuration → Certificates)"
  openssl req -x509 -newkey rsa:3072 -nodes -days 825 -subj "/CN=$(hostname)" -addext "subjectAltName=DNS:$(hostname)" \
    -keyout /var/lib/mkmg/tls/console.key -out /var/lib/mkmg/tls/console.crt >/dev/null 2>&1
  chown mkmg:mkmg /var/lib/mkmg/tls/console.key /var/lib/mkmg/tls/console.crt
  chmod 600 /var/lib/mkmg/tls/console.key /var/lib/mkmg/tls/console.crt
fi

step "Программа" "The program"
# --- release: venv + wheel, then switch the symlink ----------------------------------------------
# A venv cannot be moved (absolute paths in its scripts), so it is built in place, never in the running release:
# scripts/install-libs.sh. A first installation takes the checked libraries, an update the newest ones.
if ((FRESH)); then fresh_release; else listed_release; fi
# Code is root-owned and read-only for the service user, whatever umask the caller had.
chmod -R u=rwX,go=rX "$REL"
# Previous release = target of an existing symlink only (readlink -f would invent a path on first install).
PREV=""
[[ -L "$PREFIX/current" ]] && PREV="$(readlink "$PREFIX/current")"

# --- schema --------------------------------------------------------------------------------------
# Before the switch: the running release works with a newer schema, the new one not with the old schema (the
# filter would defer all mail). A failed upgrade stops here and leaves the running release in place.
log "db upgrade"
runuser -u mkmg -- bash -c "set -a; . '$ENVFILE'; set +a; exec '$REL/venv/bin/mkmg' db upgrade" || {
  echo "schema not upgraded; the release is not switched." >&2
  echo "\"lock timeout\" above: the database was busy (a backup, a long query) - run install.sh again." >&2
  exit 1
}
console_port() { local c; c="$(sed -n 's/^MKMG_CONSOLE_PORT=//p' "$ENVFILE" | tail -1)"; echo "${c:-8006}"; }
CONSOLE_UP=0  # new libraries must not cost the console; one that was down before is no reason to go back
if [[ -n "${TRY:-}" ]]; then
  if ss -Hltn "sport = :$(console_port)" | grep -q .; then CONSOLE_UP=1; fi
  echo "$TRY" > "$HELD"  # removed as soon as the gateway answers
fi
ln -sfn "$REL" "$PREFIX/current"
# `mkmg` without parameters is the menu, with them the command line. /usr/bin: sudo does not look into /usr/local/bin
install -d -m 755 "$PREFIX/menu"
install -m 644 "$HERE/install-menu.sh" "$HERE/uninstall.sh" "$HERE/mkmg-menu.sh" "$PREFIX/menu/"
install -m 644 "$GET" "$PREFIX/menu/get.sh"
cat > "$PREFIX/menu/mkmg" <<'EOF'
#!/bin/bash
# MK MG: made by install.sh. No parameters: the menu; otherwise the command line of the gateway.
case "${1:-}" in
  "") [[ -t 0 ]] && exec /bin/bash /opt/mkmg/menu/mkmg-menu.sh ;;
  menu|update|status|restart|logs|password|uninstall) [[ $# -eq 1 ]] && exec /bin/bash /opt/mkmg/menu/mkmg-menu.sh "$1" ;;
esac
exec /opt/mkmg/current/venv/bin/mkmg "$@"
EOF
rm -f /usr/local/bin/mkmg  # was a link into the release: never written through
install -m 755 "$PREFIX/menu/mkmg" /usr/bin/mkmg
ln -s /usr/bin/mkmg /usr/local/bin/mkmg
if ((MENU)); then echo "$UI" > "$LANG_FILE"; fi

step "Службы" "Services"
# --- service -------------------------------------------------------------------------------------
for u in "${UNITS[@]}"; do install -m 644 "$UNIT_DIR/$u.service" "/etc/systemd/system/$u.service"; done
systemctl daemon-reload
for u in "${UNITS[@]}"; do systemctl enable "$u" >/dev/null 2>&1; systemctl restart "$u"; done
# check services (not tied to the release): start if stopped, restart if their config changed
for u in mkmg-unbound mkmg-clamd mkmg-freshclam; do install -m 644 "$UNIT_DIR/$u.service" "/etc/systemd/system/$u.service"; done
install -m 644 "$UNIT_DIR/mkmg-freshclam.timer" /etc/systemd/system/mkmg-freshclam.timer
install -m 644 "$UNIT_DIR/mkmg-quarantine.service" /etc/systemd/system/mkmg-quarantine.service
install -m 644 "$UNIT_DIR/mkmg-quarantine.timer" /etc/systemd/system/mkmg-quarantine.timer
install -m 644 "$UNIT_DIR/mkmg-qreport.service" /etc/systemd/system/mkmg-qreport.service
install -m 644 "$UNIT_DIR/mkmg-qreport.timer" /etc/systemd/system/mkmg-qreport.timer
# stage 8 (ADR-0016): daily backup (root), queue metrics every minute (mkmg)
# ADR-0020: refusals on receipt from the Postfix journal every minute (mkmg, group systemd-journal)
# ADR-0022: daily update of the spam rules (root)
# ADR-0027: daily report to the administrator, every hour (mkmg)
for u in mkmg-backup mkmg-metrics mkmg-rejects mkmg-report mkmg-senders mkmg-spamrules; do
  install -m 644 "$UNIT_DIR/$u.service" "/etc/systemd/system/$u.service"
  install -m 644 "$UNIT_DIR/$u.timer" "/etc/systemd/system/$u.timer"
done
install -d -o mkmg -g mkmg -m 755 /var/lib/mkmg/metrics
# every folder of /var/lib/mkmg exists now: label them all (a new folder does not inherit the type)
if command -v selinuxenabled >/dev/null && selinuxenabled; then restorecon -R /var/lib/mkmg; fi
install -m 644 "$UNIT_DIR/mkmg-root.service" /etc/systemd/system/mkmg-root.service
install -m 644 "$UNIT_DIR/mkmg-root.path" /etc/systemd/system/mkmg-root.path
install -m 644 "$UNIT_DIR/mkmg-spamd-kam.service" /etc/systemd/system/mkmg-spamd-kam.service  # started by `checks apply`
install -m 644 "$UNIT_DIR/mkmg-spamrules-recover.service" /etc/systemd/system/mkmg-spamrules-recover.service
install -m 644 "$UNIT_DIR/mkmg-net-recover.service" /etc/systemd/system/mkmg-net-recover.service
install -m 644 "$UNIT_DIR/mkmg-net.service" /etc/systemd/system/mkmg-net.service
install -m 644 "$UNIT_DIR/mkmg-net.path" /etc/systemd/system/mkmg-net.path
# ADR-0030: the server console; the socket is for the console's group, a window is one /bin/login
install -m 644 "$UNIT_DIR/mkmg-terminal.socket" /etc/systemd/system/mkmg-terminal.socket
install -m 644 "$UNIT_DIR/mkmg-terminal@.service" /etc/systemd/system/mkmg-terminal@.service
# ADR-0037: attachments of the quarantine are opened by a process of its own for each file
install -m 644 "$UNIT_DIR/mkmg-preview.socket" /etc/systemd/system/mkmg-preview.socket
install -m 644 "$UNIT_DIR/mkmg-preview@.service" /etc/systemd/system/mkmg-preview@.service
# the package updates the rules without a check and without a way back: ours does it instead (uninstall unmasks)
sa_timer="$(systemctl is-enabled sa-update.timer 2>/dev/null || true)"
if [[ "$sa_timer" != masked ]]; then
  echo "$sa_timer" > /etc/mkmg/sa-update-timer-masked  # by us: uninstall and a rollback bring this state back
  systemctl mask --now sa-update.timer >/dev/null 2>&1 || true
fi
systemctl reset-failed sa-update.timer >/dev/null 2>&1 || true  # masking a running timer leaves it "failed"
systemctl daemon-reload
# right before the restart: an install that stops above must find these files still different next time
# check services: fixed configs from the package; restart only when a config changed
CHANGED_SVC=()
for pair in clamd.conf:mkmg-clamd; do  # unbound.conf is generated by `mkmg checks apply`
  f="${pair%%:*}"; svc="${pair##*:}"
  if ! cmp -s "$CONF_DIR/$f" "/etc/mkmg/$f"; then install -m 644 "$CONF_DIR/$f" "/etc/mkmg/$f"; CHANGED_SVC+=("$svc"); fi
done
for u in mkmg-unbound mkmg-clamd spamassassin; do systemctl enable --now "$u" >/dev/null 2>&1; done
for u in "${CHANGED_SVC[@]}"; do systemctl restart "$u"; done
systemctl enable --now mkmg-freshclam.timer >/dev/null 2>&1
systemctl enable --now mkmg-quarantine.timer mkmg-qreport.timer >/dev/null 2>&1
systemctl enable --now mkmg-backup.timer mkmg-metrics.timer mkmg-rejects.timer mkmg-report.timer mkmg-senders.timer mkmg-spamrules.timer >/dev/null 2>&1
systemctl enable mkmg-spamrules-recover.service mkmg-net-recover.service >/dev/null 2>&1
systemctl enable --now mkmg-root.path mkmg-net.path >/dev/null 2>&1
"$PREFIX/current/venv/bin/mkmg" backup index || true  # the list the console shows
systemctl enable --now mkmg-terminal.socket mkmg-preview.socket >/dev/null 2>&1

# --- health; roll the symlink back if the new release does not come up --------------------------
wait_health() {
  for _ in $(seq 1 30); do
    curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}
wait_port() {
  for _ in $(seq 1 30); do ss -Hltn "sport = :$1" | grep -q . && return 0; sleep 1; done
  return 1
}
prune_releases() {
  # keep the current and the previous release, plus the two newest others; never the running one
  local keep_cur keep_prev
  keep_cur="$(readlink "$PREFIX/current")"; keep_prev="$PREV"
  ls -1dt "$PREFIX"/releases/*/ 2>/dev/null | sed "s#/\$##" | while read -r d; do
    [[ "$d" == "$keep_cur" || "$d" == "$keep_prev" ]] && continue
    echo "$d"
  done | tail -n +3 | xargs -r rm -rf
}
if wait_health && wait_port 10040 && { ((!CONSOLE_UP)) || wait_port "$(console_port)"; }; then
  log "web OK: $(curl -fsS "http://127.0.0.1:$PORT/health"); policy listening on 127.0.0.1:10040"
  if [[ -n "${TRY:-}" ]]; then rm -f "$HELD"; fi
  prune_releases
  if ((MENU && !UPDATE)); then apply_answers; fi
  # --- Postfix: generated config, then (re)start; a config Postfix rejects is restored by apply ----
  # A failed apply is a settings problem, not a code problem: the code is NOT rolled back, because the
  # previous release may not know the settings that need fixing. Postfix keeps its last good files.
  # --- rules: the starter set (PLAN §5.4) when there are no rules yet; existing rules are never touched
  # (--if-empty checks inside the same database session: a failed query never wipes existing rules)
  "$PREFIX/current/venv/bin/mkmg" rules import --starter --apply --if-empty --add-missing --actor install | tail -1 \
    || problem "Стартовые правила не загружены" "starter rules not imported; until rules exist, virus and broken MIME are held (stage 2)"
  step "Антивирус и антиспам, загрузка баз" "Antivirus and antispam, their data"
  # --- checks: SpamAssassin + freshclam configs from settings; services must answer before mail flows
  if ! "$PREFIX/current/venv/bin/mkmg" checks apply; then
    problem "Проверки писем не настроены: почта ждёт в очереди" "check services configuration not applied (see above); mail waits in the queue until fixed"
  fi
  for p in 5353 783; do wait_port "$p" || problem "Служба проверки на порту $p не отвечает: почта ждёт в очереди" "port $p not listening yet"; done
  log "waiting for clamd to load signatures (up to 5 min)"
  for _ in $(seq 1 300); do ss -Hltn "sport = :3310" | grep -q . && break; sleep 1; done
  ss -Hltn "sport = :3310" | grep -q . && log "clamd listening on 127.0.0.1:3310" \
    || problem "Антивирус не запустился: почта ждёт в очереди" "clamd not listening yet; the filter defers mail (exit 75) until it is"
  step "Почта" "Mail"
  # its cache is opened by the reload in `postfix apply`: the label must be right before it
  if command -v selinuxenabled >/dev/null && selinuxenabled; then [[ ! -d /var/lib/postfix ]] || restorecon -R /var/lib/postfix || true; fi
  # the file says that the firewall is ours: `postfix apply` opens the ports and lists them in it
  if ((OPEN_FW)) && systemctl is-active --quiet firewalld; then touch /etc/mkmg/firewall-ports; fi
  if ! "$PREFIX/current/venv/bin/mkmg" postfix apply; then
    echo "postfix configuration not applied. Fix the settings (mkmg settings set ...)," >&2
    echo "then run: mkmg postfix apply && systemctl enable --now postfix" >&2
    exit 1
  fi
  # on a new host the folder appears during `postfix apply`, with the label of its parent: Postfix would not start
  if command -v selinuxenabled >/dev/null && selinuxenabled; then restorecon -R /etc/aliases* /var/lib/postfix || true; fi
  systemctl enable --now postfix >/dev/null 2>&1
  PORT_IN="$(mail_port mail.port_in 25)"; PORT_OUT="$(mail_port mail.port_out 26)"
  if wait_port "$PORT_IN" && wait_port "$PORT_OUT"; then
    if ((OPEN_FW)) && systemctl is-active --quiet firewalld; then  # listed but closed: /etc/mkmg from a backup
      for p in $(cat /etc/mkmg/firewall-ports); do
        firewall-cmd -q --query-port="$p" || firewall-cmd -q --add-port="$p"
        firewall-cmd -q --permanent --query-port="$p" || firewall-cmd -q --permanent --add-port="$p"
      done
    fi
    if [[ -f /etc/mkmg/firewall-ports ]]; then log "firewalld, ports opened by MK MG: $(cat /etc/mkmg/firewall-ports)"; fi
    # it may have moved while this script ran (a port nobody confirmed goes back by itself)
    CONSOLE_PORT="$(console_port)"
    wait_port "$CONSOLE_PORT" && log "console: https://$(hostname):$CONSOLE_PORT/" \
      || problem "Консоль не отвечает на порту $CONSOLE_PORT" "console not listening on $CONSOLE_PORT (journalctl -u mkmg-console)"
    if [[ -z "$("$PREFIX/current/venv/bin/mkmg" users list 2>/dev/null)" ]]; then
      log "no console account yet: mkmg users add NAME --role admin   (asks for a password)"
    fi
    log "OK $(basename "$REL"): postfix listening on $PORT_IN and $PORT_OUT"
    if ((MENU)); then rm -f "$UNFINISHED"; farewell >&"$UI_OUT"; fi
    exit 0
  fi
  echo "postfix did not start listening on $PORT_IN/$PORT_OUT" >&2; journalctl -u postfix -n 30 --no-pager >&2 || true
  exit 1
fi
echo "health check failed for $VERSION" >&2
journalctl -u mkmg-web -u mkmg-policy -u mkmg-console -n 40 --no-pager >&2 || true
if [[ -n "$PREV" && "$PREV" != "$REL" && -x "$PREV/venv/bin/mkmg" ]]; then
  log "rolling back to $PREV"; ln -sfn "$PREV" "$PREFIX/current"; systemctl restart mkmg-web
  if ! "$PREV/venv/bin/mkmg" spamrules --help >/dev/null 2>&1; then  # that release leaves the rules to the package
    systemctl disable --now mkmg-spamrules.timer mkmg-spamrules-recover.service >/dev/null 2>&1 || true
    if [[ -f /etc/mkmg/sa-update-timer-masked ]]; then
      systemctl unmask sa-update.timer >/dev/null 2>&1 || true
      if [[ "$(cat /etc/mkmg/sa-update-timer-masked)" == enabled ]]; then systemctl enable --now sa-update.timer >/dev/null 2>&1 || true; fi
      rm -f /etc/mkmg/sa-update-timer-masked
    fi
  fi
  "$PREV/venv/bin/mkmg" net --help >/dev/null 2>&1 || systemctl disable --now mkmg-net-recover.service mkmg-net.path mkmg-terminal.socket >/dev/null 2>&1 || true
  "$PREV/venv/bin/python" -I -c "import gw.quarantine.preview" 2>/dev/null || systemctl disable --now mkmg-preview.socket >/dev/null 2>&1 || true
  "$PREV/venv/bin/mkmg" quarantine report --help >/dev/null 2>&1 || systemctl disable --now mkmg-qreport.timer >/dev/null 2>&1 || true
  "$PREV/venv/bin/mkmg" report --help >/dev/null 2>&1 || systemctl disable --now mkmg-report.timer >/dev/null 2>&1 || true
  "$PREV/venv/bin/mkmg" report senders --help >/dev/null 2>&1 || systemctl disable --now mkmg-senders.timer >/dev/null 2>&1 || true
  if "$PREV/venv/bin/mkmg" events --help >/dev/null 2>&1; then systemctl restart mkmg-syslog || true
  else systemctl disable --now mkmg-syslog >/dev/null 2>&1 || true; fi
  systemctl restart mkmg-console 2>/dev/null || true  # it may already run the new release
  # an older release may not have the policy command: Postfix then answers 451 (retry), mail waits
  systemctl restart mkmg-policy || true
  if wait_health; then BACK=1; log "rollback OK: $(curl -fsS "http://127.0.0.1:$PORT/health")"
  else echo "rollback to $PREV did not come up either" >&2; fi
else
  log "no previous release to roll back to; stopping mkmg-web and mkmg-policy"
  systemctl stop mkmg-web mkmg-policy mkmg-console mkmg-syslog || true
fi
exit 1
