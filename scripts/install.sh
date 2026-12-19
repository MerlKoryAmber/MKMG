#!/usr/bin/env bash
# MK MG install / update — AlmaLinux 10, no containers. Idempotent: safe to run again for an update.
#
#   install.sh --wheel /path/mkmg-<ver>-py3-none-any.whl
#
# Stage 1a scope (PLAN.md §8): PostgreSQL + schema, mkmg-web with /health on 127.0.0.1.
# Ports 25/26 are NOT opened or used here (stage 1b). firewalld is not touched at all.
# Shared host rules (PLAN.md §1.2 п. 9): only our own packages, users, dirs and unit; no reloads.
set -euo pipefail

WHEEL=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --wheel) WHEEL="${2:?}"; shift 2 ;;
    -h|--help) sed -n '2,9p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -f "$WHEEL" ]] || { echo "--wheel <file> is required" >&2; exit 2; }
grep -q 'release 10' /etc/almalinux-release 2>/dev/null || { echo "AlmaLinux 10 expected" >&2; exit 1; }

HERE="$(cd "$(dirname "$0")" && pwd)"
WHEEL="$(cd "$(dirname "$WHEEL")" && pwd)/$(basename "$WHEEL")"
cd /  # runuser to postgres/mkmg must not start in /root
umask 022
VERSION="$(basename "$WHEEL" | sed -E 's/^mkmg-([^-]+)-.*/\1/')"
PREFIX=/opt/mkmg
REL="$PREFIX/releases/$VERSION"
ENVFILE=/etc/mkmg/mkmg.env
UNIT=/etc/systemd/system/mkmg-web.service
log() { echo "[mkmg-install] $*"; }

# --- web port must be free or already ours --------------------------------------------------------
PORT=8600
if [[ -f "$ENVFILE" ]]; then PORT="$(sed -n 's/^MKMG_WEB_PORT=//p' "$ENVFILE" | tail -1)"; PORT="${PORT:-8600}"; fi
if ss -Hltn "sport = :$PORT" | grep -q . && ! systemctl is-active --quiet mkmg-web; then
  echo "port $PORT is busy and not by mkmg-web — refusing to continue" >&2; exit 1
fi

# --- packages: install only what is missing, never upgrade others ---------------------------------
need=()
for p in postgresql-server python3 python3-pip; do rpm -q "$p" >/dev/null 2>&1 || need+=("$p"); done
if ((${#need[@]})); then log "dnf install ${need[*]}"; dnf -y -q install "${need[@]}"; fi

# --- PostgreSQL ----------------------------------------------------------------------------------
if [[ ! -f /var/lib/pgsql/data/PG_VERSION ]]; then log "initdb"; postgresql-setup --initdb >/dev/null; fi
systemctl enable --now postgresql >/dev/null 2>&1
for _ in $(seq 1 30); do runuser -u postgres -- psql -qtAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done

# --- system user and directories -----------------------------------------------------------------
id mkmg >/dev/null 2>&1 || { log "user mkmg"; useradd --system --home-dir /var/lib/mkmg --shell /sbin/nologin mkmg; }
install -d -o mkmg -g mkmg -m 700 /var/lib/mkmg
install -d -o root -g mkmg -m 750 /etc/mkmg
install -d -m 755 "$PREFIX" "$PREFIX/releases"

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

# --- release: venv + wheel, then switch the symlink ----------------------------------------------
if [[ ! -x "$REL/venv/bin/mkmg" ]]; then
  log "release $VERSION"
  rm -rf "$REL"
  python3 -m venv "$REL/venv"
  "$REL/venv/bin/pip" install -q --disable-pip-version-check "$WHEEL"
fi
# Code is root-owned and read-only for the service user, whatever umask the caller had.
chmod -R u=rwX,go=rX "$REL"
PREV="$(readlink -f "$PREFIX/current" 2>/dev/null || true)"
ln -sfn "$REL" "$PREFIX/current"

# --- schema --------------------------------------------------------------------------------------
log "db upgrade"
runuser -u mkmg -- bash -c "set -a; . '$ENVFILE'; set +a; exec '$PREFIX/current/venv/bin/mkmg' db upgrade"

# --- service -------------------------------------------------------------------------------------
install -m 644 "$HERE/mkmg-web.service" "$UNIT"
systemctl daemon-reload
systemctl enable mkmg-web >/dev/null 2>&1
systemctl restart mkmg-web

# --- health; roll the symlink back if the new release does not come up --------------------------
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
    log "OK $VERSION: $(curl -fsS "http://127.0.0.1:$PORT/health")"; exit 0
  fi
  sleep 1
done
echo "health check failed for $VERSION" >&2
if [[ -n "$PREV" && "$PREV" != "$REL" ]]; then
  log "rolling back to $PREV"; ln -sfn "$PREV" "$PREFIX/current"; systemctl restart mkmg-web
fi
journalctl -u mkmg-web -n 30 --no-pager >&2 || true
exit 1
