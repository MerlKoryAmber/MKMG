#!/usr/bin/env bash
# MK MG failure runs (stage 8a, ADR-0016 п. 7) on a LAB host with the test sink. Never on production:
# it stops PostgreSQL, ClamAV (SIGSTOP) and the gateway resolver, points AD at nothing and mounts a full
# tmpfs over the quarantine folder, breaks mkmg.env and puts a crashing stub in place of the mkmg program — each for a minute or two, everything restored at the end.
#
#   failtest.sh --rcpt EXISTING@DOMAIN [--n 10] [--only env,program]
#
# For every failure: N messages, then raw numbers — sent / refused 4xx / refused 5xx / in the queue /
# delivered / quarantined — during the failure and after recovery. PASS only when no 5xx was given and
# accepted = delivered + quarantined with an empty queue after recovery: no message lost.
set -uo pipefail
cd /
RCPT=""; N=10; ONLY=""
while [[ $# -gt 0 ]]; do
  case "$1" in --rcpt) RCPT="${2:?}"; shift 2 ;; --n) N="${2:?}"; shift 2 ;; --only) ONLY="${2:?}"; shift 2 ;; *) echo "unknown: $1" >&2; exit 2 ;; esac
done
[[ $EUID -eq 0 && -n "$RCPT" ]] || { echo "run as root: failtest.sh --rcpt user@domain [--n 10]" >&2; exit 2; }
systemctl is-active --quiet mkmg-test-sink || { echo "test sink not running: lab hosts only" >&2; exit 2; }
MKMG=/opt/mkmg/current/venv/bin/mkmg
SINK=/var/lib/mkmg-sink
QDIR=/var/lib/mkmg/quarantine
TAG="claude-fail-$(date +%s)-$RANDOM"
PASS=0; FAIL=0
ok()  { echo "PASS  $*"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $*"; FAIL=$((FAIL+1)); }
setting() { $MKMG settings get "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin))'; }
export PORT_IN; PORT_IN=$(setting mail.port_in)
db() { runuser -u mkmg -- psql -qtA -d mkmg -c "$1"; }

SCENARIOS="ad db disk clam dns env program"
for w in ${ONLY//,/ }; do [[ " $SCENARIOS " == *" $w "* ]] || { echo "unknown scenario: $w (one of: $SCENARIOS)" >&2; exit 2; }; done
exec 9>/run/claude-failtest.lock; flock -n 9 || { echo "another failtest.sh is running" >&2; exit 2; }
want() { [[ -z "$ONLY" || ",$ONLY," == *",$1,"* ]]; }
ENV_FILE=/etc/mkmg/mkmg.env
BIN=$(readlink -f /opt/mkmg/current)/venv/bin/mkmg; BIN_OFF="$BIN.claude-off"
# what a killed run left behind must never be taken for the state to come back to
if [[ -e "$BIN_OFF" ]] || grep -q claude-bad "$ENV_FILE"; then
  echo "an earlier run was killed: put back $BIN_OFF -> $BIN and /root/claude-failtest-env.* -> $ENV_FILE first" >&2; exit 2
fi
BIN_SUM=$(sha256sum < "$BIN")
restore_program() {  # the same file with its owner, mode and SELinux label
  [[ -e "$BIN_OFF" ]] && mv -f "$BIN_OFF" "$BIN"
  cmp -s "$ENV_BAK" "$ENV_FILE" || cat "$ENV_BAK" > "$ENV_FILE"
}
ORIG_AD=$(setting ad.servers) && ORIG_TIMEOUT=$(setting check.timeout_seconds) \
  || { echo "the settings cannot be read: nothing started" >&2; exit 2; }
ENV_BAK=$(mktemp /root/claude-failtest-env.XXXXXX) && cp -p "$ENV_FILE" "$ENV_BAK" || exit 2
CLEANED=0
cleanup() {
  ((CLEANED)) && return 0; CLEANED=1
  trap '' INT TERM HUP  # a second Ctrl-C must not stop the restoring
  restore_program
  mountpoint -q "$QDIR" && umount "$QDIR"
  systemctl kill -s SIGCONT mkmg-clamd >/dev/null 2>&1
  for u in postgresql mkmg-unbound mkmg-clamd; do systemctl is-active --quiet "$u" || systemctl start "$u"; done
  for _ in $(seq 1 60); do db "select 1" >/dev/null 2>&1 && break; sleep 1; done
  $MKMG settings set ad.servers "$ORIG_AD" --actor claude-failtest >/dev/null 2>&1
  $MKMG settings set check.timeout_seconds "$ORIG_TIMEOUT" --actor claude-failtest >/dev/null 2>&1
  postqueue -f
  for _ in $(seq 1 120); do [[ $(qcount "$TAG") -eq 0 ]] && break; sleep 1; done
  postqueue -j 2>/dev/null | python3 -I -c 'import json,sys
for l in sys.stdin:
    m = json.loads(l)
    if sys.argv[1] in json.dumps(m): print(m["queue_id"])' "$TAG" | xargs -r -n1 postsuper -d >/dev/null 2>&1
  grep -rl -- "$TAG" "$SINK" 2>/dev/null | xargs -r rm -f
  # what is in the quarantine stays there with its records until its term ends (owner 22.12.2026)
  db "delete from actions_log where gw_id in (select gw_id from messages where env_from like '$TAG%')
        and gw_id not in (select gw_id from quarantine_items);
      delete from messages where env_from like '$TAG%' and gw_id not in (select gw_id from quarantine_items);" >/dev/null 2>&1 || echo "WARN synthetic rows left ($TAG)" >&2
  local left=(); [[ -x "$BIN" && ! -e "$BIN_OFF" && "$(sha256sum < "$BIN")" == "$BIN_SUM" ]] || left+=("$BIN")
  cmp -s "$ENV_BAK" "$ENV_FILE" && rm -f "$ENV_BAK" || left+=("$ENV_FILE (copy: $ENV_BAK)")
  [[ "$(setting ad.servers)" == "$ORIG_AD" ]] || left+=("ad.servers")
  [[ "$(setting check.timeout_seconds)" == "$ORIG_TIMEOUT" ]] || left+=("check.timeout_seconds")
  for u in postgresql mkmg-unbound mkmg-clamd mkmg-policy postfix; do systemctl is-active --quiet "$u" || left+=("$u"); done
  if ((${#left[@]})); then echo "STAND NOT RESTORED: ${left[*]}" >&2; return 1; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

# send SCENARIO KIND → prints "accepted refused4 refused5"; KIND: clean | eicar
send() {
  python3 -I - "$TAG-$1" "$RCPT" "$N" "$2" <<'PY'
import smtplib, sys
tag, rcpt, n, kind = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
acc = r4 = r5 = 0
for i in range(n):
    sender = f"{tag}-{i}@example.org"
    body = (b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n") if kind == "eicar" \
        else b"synthetic failure test\r\n"
    msg = f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {tag}-{i}\r\n\r\n".encode() + body
    try:
        s = smtplib.SMTP("127.0.0.1", int(__import__("os").environ["PORT_IN"]), timeout=90); s.ehlo("failtest.example.org")
        s.sendmail(sender, [rcpt], msg); s.quit(); acc += 1
    except smtplib.SMTPRecipientsRefused as e:
        code = list(e.recipients.values())[0][0]; r4 += 400 <= code < 500; r5 += code >= 500
    except smtplib.SMTPResponseException as e:
        r4 += 400 <= e.smtp_code < 500; r5 += e.smtp_code >= 500
    except (OSError, smtplib.SMTPException):
        r4 += 1  # connection refused or dropped: the sender's server keeps the message and retries
print(acc, r4, r5)
PY
}
qcount()   { postqueue -j 2>/dev/null | grep -c -- "$1" || true; }
delivered(){ grep -rl -- "Subject: $1" "$SINK" 2>/dev/null | wc -l; }
# a bounce carries the headers of the message, so "delivered" would count it as well
bounced()  { grep -rl -- "Subject: $1" "$SINK" 2>/dev/null | xargs -r grep -l "^Subject: Undelivered Mail Returned to Sender" | wc -l; }
quarantined() { db "select count(*) from quarantine_items q join messages m using (gw_id) where m.env_from like '$1%'" 2>/dev/null || echo "?"; }

# reconcile SCENARIO ACCEPTED R4 R5 → waits for the queue to drain after recovery, then judges
reconcile() {
  local s="$TAG-$1" acc=$2 r4=$3 r5=$4 q d qr b
  postqueue -f
  for _ in $(seq 1 180); do
    q=$(qcount "$s"); d=$(delivered "$s"); qr=$(quarantined "$s")
    [[ "$q" -eq 0 && $((d + qr)) -ge "$acc" ]] && break; sleep 1
  done
  q=$(qcount "$s"); d=$(delivered "$s"); qr=$(quarantined "$s")
  b=$(bounced "$s"); d=$((d - b))
  local line="sent $N: accepted $acc, refused 4xx $r4, refused 5xx $r5 | after recovery: delivered $d, quarantined $qr, returned to the sender $b, queue $q"
  if [[ "$r5" -eq 0 && "$b" -eq 0 && "$q" -eq 0 && $((d + qr)) -eq "$acc" && $((acc + r4)) -eq "$N" ]]; then ok "$1: $line"; else bad "$1: $line"; fi
}
# stuck SCENARIO ACCEPTED → the failure really happened: everything accepted waits, nothing went on or back
stuck() {
  local s="$TAG-$1" q d b; q=$(qcount "$s"); d=$(delivered "$s"); b=$(bounced "$s")
  [[ "$2" -eq "$N" && "$q" -eq "$N" && "$d" -eq 0 && "$b" -eq 0 ]] && ok "$1: all $N messages wait in the queue during the failure" \
    || bad "$1: during the failure accepted $2, queue $q, delivered $d, returned $b of $N"
}
during() { echo "      during the failure: queue $(qcount "$TAG-$1"), delivered $(delivered "$TAG-$1"), quarantined $(quarantined "$TAG-$1"), returned $(bounced "$TAG-$1")"; }

if want ad; then
echo "== 1. AD unreachable (list download fails, the last list keeps serving)"
$MKMG settings set ad.servers claude-unreachable.invalid --actor claude-failtest >/dev/null
$MKMG ad sync >/dev/null 2>&1 && echo "      (sync unexpectedly ok)"
read -r a r4 r5 < <(send ad clean); sleep 5; during ad
$MKMG settings set ad.servers "$ORIG_AD" --actor claude-failtest >/dev/null
reconcile ad "$a" "$r4" "$r5"
fi

if want db; then
echo "== 2. database stopped"
systemctl stop postgresql
read -r a r4 r5 < <(send db clean); sleep 5; during_q=$(qcount "$TAG-db")
echo "      during the failure: queue $during_q, delivered $(delivered "$TAG-db") (quarantine not countable: database down)"
systemctl start postgresql; for _ in $(seq 1 60); do db "select 1" >/dev/null 2>&1 && break; sleep 1; done
reconcile db "$a" "$r4" "$r5"
fi

if want disk; then
echo "== 3. disk full under the quarantine (tmpfs 1 MB filled; the host disk is never filled)"
mount -t tmpfs -o size=1m,mode=700,uid=$(id -u mkmg),gid=$(id -g mkmg),context=system_u:object_r:mkmg_var_lib_t:s0 \
  claude-failtest "$QDIR"
# fill ONLY a tmpfs mounted right here: never the real quarantine, never the host disk
if mountpoint -q "$QDIR" && [[ "$(findmnt -n -o FSTYPE,SOURCE "$QDIR")" == "tmpfs claude-failtest" ]]; then
  dd if=/dev/zero of="$QDIR/claude-fill" bs=64k 2>/dev/null; df -h "$QDIR" | tail -1 | awk '{print "      quarantine fs: "$3" used, "$4" free"}'
  read -r a r4 r5 < <(send disk eicar); sleep 10; during disk
  umount "$QDIR"
  reconcile disk "$a" "$r4" "$r5"
else
  bad "disk: tmpfs not mounted over $QDIR — scenario skipped, nothing filled"
fi
fi

if want clam; then
echo "== 4. ClamAV hung (SIGSTOP), check timeout 10 s"
$MKMG settings set check.timeout_seconds 10 --actor claude-failtest >/dev/null
systemctl kill -s SIGSTOP mkmg-clamd
read -r a r4 r5 < <(send clam clean); sleep 20; during clam
systemctl kill -s SIGCONT mkmg-clamd
$MKMG settings set check.timeout_seconds "$ORIG_TIMEOUT" --actor claude-failtest >/dev/null
reconcile clam "$a" "$r4" "$r5"
fi

if want dns; then
echo "== 5. gateway DNS stopped (mkmg-unbound; the host resolver is not touched)"
systemctl stop mkmg-unbound
read -r a r4 r5 < <(send dns clean); sleep 10; during dns
systemctl start mkmg-unbound
reconcile dns "$a" "$r4" "$r5"
fi

if want env; then
echo "== 6. mkmg.env is broken (a port that is not a number): every start of the filter fails"
printf '\nMKMG_WEB_PORT=claude-bad\n' >> "$ENV_FILE"
read -r a r4 r5 < <(send env clean); sleep 8; stuck env "$a"
restore_program
reconcile env "$a" "$r4" "$r5"
fi

if want program; then
echo "== 7. the mkmg program crashes with exit code 1 (a broken installation): only Postfix can keep the message"
# (a program that is missing altogether is deferred by Postfix itself)
mv -n "$BIN" "$BIN_OFF" && printf '#!/bin/sh\nexit 1\n' > "$BIN" && chmod 755 "$BIN" && chcon --reference="$BIN_OFF" "$BIN" 2>/dev/null
read -r a r4 r5 < <(send program clean); sleep 8; stuck program "$a"
restore_program
reconcile program "$a" "$r4" "$r5"
fi

echo "== result: $PASS passed, $FAIL failed ($TAG)"
cleanup || FAIL=$((FAIL+1))
for u in linuxops-web nginx cockpit.socket sshd; do printf "%s=%s " "$u" "$(systemctl is-active "$u")"; done; echo
exit $(( FAIL > 0 || PASS == 0 ))
