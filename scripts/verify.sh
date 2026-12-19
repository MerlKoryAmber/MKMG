#!/usr/bin/env bash
# MK MG stage gate on a LAB host with the test sink (install.sh --test-sink). Never run on a production host:
# it stops PostgreSQL for a few seconds and changes ad.servers temporarily (restored at the end).
#
#   verify.sh --rcpt EXISTING@DOMAIN
#
# EXISTING@DOMAIN: an address that has a mailbox in AD (DOMAIN must be in mail.relay_domains).
# Synthetic messages use the claude-verify- prefix and are removed from the sink, queue and DB afterwards.
set -uo pipefail
cd /  # runuser to mkmg/postgres must not start in /root
RCPT=""
while [[ $# -gt 0 ]]; do
  case "$1" in --rcpt) RCPT="${2:?}"; shift 2 ;; *) echo "unknown argument: $1" >&2; exit 2 ;; esac
done
[[ $EUID -eq 0 && -n "$RCPT" ]] || { echo "run as root: verify.sh --rcpt user@domain" >&2; exit 2; }
systemctl is-active --quiet mkmg-test-sink || { echo "test sink not running: lab hosts only" >&2; exit 2; }
DOMAIN="${RCPT#*@}"
MKMG=/opt/mkmg/current/venv/bin/mkmg
SINK=/var/lib/mkmg-sink
NONCE="claude-verify-$(date +%s)-$RANDOM"
FROM="$NONCE@example.org"
PASS=0; FAIL=0
ok()   { echo "PASS  $*"; PASS=$((PASS+1)); }
bad()  { echo "FAIL  $*"; FAIL=$((FAIL+1)); }
setting() { $MKMG settings get "$1" | python3 -c 'import json,sys; print(json.load(sys.stdin))'; }

# Whatever happens (failure, Ctrl-C, kill): PostgreSQL up, ad.servers back, synthetic mail removed.
ORIG_AD_SERVERS=$(setting ad.servers)
CLEANED=0
cleanup() {
  ((CLEANED)) && return 0
  CLEANED=1
  local db_up=0 problems=()
  systemctl is-active --quiet postgresql || systemctl start postgresql
  for _ in $(seq 1 90); do runuser -u postgres -- psql -qtAc 'select 1' >/dev/null 2>&1 && { db_up=1; break; }; sleep 1; done
  if ((db_up)); then
    for _ in 1 2 3; do
      [[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && break
      $MKMG settings set ad.servers "$ORIG_AD_SERVERS" --actor claude-verify >/dev/null 2>&1; sleep 1
    done
    [[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] || problems+=("ad.servers is not $ORIG_AD_SERVERS")
  else
    problems+=("postgresql does not answer: start it, then: mkmg settings set ad.servers '$ORIG_AD_SERVERS'")
  fi
  grep -rl -- "$NONCE" "$SINK" 2>/dev/null | xargs -r rm -f
  postqueue -j 2>/dev/null | python3 -I -c 'import json,sys
for l in sys.stdin:
    m = json.loads(l)
    if sys.argv[1] in json.dumps(m): print(m["queue_id"])' "$NONCE" | xargs -r -n1 postsuper -d >/dev/null 2>&1
  runuser -u mkmg -- psql -qtA -d mkmg -v ON_ERROR_STOP=1 -v nonce="$NONCE%" <<'SQL' >/dev/null
delete from messages where gw_id in (select gw_id from recipients where address like :'nonce')
                        or env_from like :'nonce';
delete from ad_unknown where address like :'nonce';
SQL
  (( $? == 0 )) || problems+=("synthetic rows not deleted from the database")
  if ((${#problems[@]})); then
    echo "STAND NOT RESTORED:" >&2; printf '  - %s\n' "${problems[@]}" >&2; return 1
  fi
  return 0
}
# EXIT runs the cleanup once; INT/TERM end the script (the EXIT trap then cleans up).
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# smtp PORT FROM RCPT SUBJECT → prints "<rcpt code> <data code>" (data code "-" when RCPT was refused)
smtp() {
  python3 -I - "$@" <<'PY'
import smtplib, sys
port, sender, rcpt, subject = sys.argv[1:5]
s = smtplib.SMTP("127.0.0.1", int(port), timeout=60)
s.ehlo("verify.example.org")
s.mail(sender)
code, _ = s.rcpt(rcpt)
data = "-"
if code < 300:
    data, _ = s.data(f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {subject}\r\n\r\nsynthetic test\r\n".encode())
s.quit()
print(code, data)
PY
}
sink_file() {  # file in the sink that contains $1, waiting up to 60 s
  for _ in $(seq 1 60); do f=$(grep -rl -- "$1" "$SINK" 2>/dev/null | head -1); [[ -n "$f" ]] && { echo "$f"; return 0; }; sleep 1; done
  return 1
}
gw_of() { sed -n 's/^X-MKMG-ID: \(gw-[0-9a-z]*\).*/\1/p' "$1" | head -1; }

echo "== listeners"
for p in 25 26 10040 8600 2526; do ss -Hltn "sport = :$p" | grep -q . && ok "port $p listening" || bad "port $p not listening"; done

echo "== inbound to an existing mailbox → sink, X-MKMG-ID, DB direction=in"
r=$(smtp 25 "$FROM" "$RCPT" "$NONCE-in"); [[ "$r" == "250 250" ]] && ok "accepted ($r)" || bad "inbound: $r"
if f=$(sink_file "$NONCE-in"); then
  g=$(gw_of "$f"); [[ -n "$g" ]] && ok "delivered to sink with $g" || bad "no X-MKMG-ID in $f"
  sleep 2  # the "status=sent" log line follows the sink's 250
  t=$($MKMG trace "$g" 2>/dev/null)
  grep -q '"direction": "in"' <<<"$t" && grep -q '"outcome": "passed"' <<<"$t" && ok "trace: in, passed" || bad "trace: $t"
  grep -q 'relay=127.0.0.1\[127.0.0.1\]:2526' <<<"$t" && ok "trace shows delivery to the sink" || bad "trace has no delivery line"
else bad "inbound not in the sink after 60 s"; fi

echo "== AD list: downloaded, contains the test mailbox"
$MKMG ad sync >/dev/null && ok "ad sync: $($MKMG ad status | tr -d '\n ' )" || bad "ad sync failed"

echo "== unknown mailbox → 450 first, 550 after the next download"
r=$(smtp 25 "$FROM" "$NONCE-nobody@$DOMAIN" "$NONCE-x"); [[ "$r" == 450* ]] && ok "unknown, first time: $r" || bad "unknown first: $r"
sleep 1; $MKMG ad sync >/dev/null
r=$(smtp 25 "$FROM" "$NONCE-nobody@$DOMAIN" "$NONCE-x"); [[ "$r" == 550* ]] && ok "unknown after download: $r" || bad "unknown after download: $r"
echo "== foreign domain on port 25 → refused (no open relay)"
r=$(smtp 25 "$FROM" "$NONCE@example.net" "$NONCE-x"); [[ "$r" == 5* ]] && ok "relay denied: $r" || bad "relay: $r"

echo "== outbound via 26 from a trusted network → sink, direction=out"
r=$(smtp 26 "$RCPT" "$NONCE-out@example.net" "$NONCE-out"); [[ "$r" == "250 250" ]] && ok "accepted ($r)" || bad "outbound: $r"
if f=$(sink_file "$NONCE-out"); then
  g=$(gw_of "$f"); $MKMG trace "$g" --db-only | grep -q '"direction": "out"' && ok "outbound $g direction=out" || bad "outbound trace"
else bad "outbound not in the sink after 60 s"; fi

echo "== AD unavailable → download refused, previous list keeps serving (existing mailbox accepted)"
$MKMG settings set ad.servers claude-unreachable.invalid --actor claude-verify >/dev/null
$MKMG ad sync >/dev/null 2>&1 && bad "sync against an unreachable DC reported ok" || ok "sync against an unreachable DC refused"
r=$(smtp 25 "$FROM" "$RCPT" "$NONCE-adown"); [[ "$r" == "250 250" ]] && ok "AD down, known mailbox accepted" || bad "AD down: $r"
sink_file "$NONCE-adown" >/dev/null && ok "AD-down message delivered" || bad "AD-down message missing"
$MKMG settings set ad.servers "$ORIG_AD_SERVERS" --actor claude-verify >/dev/null
[[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && ok "ad.servers restored" || bad "ad.servers NOT restored"
$MKMG ad sync >/dev/null && ok "sync after restore ok" || bad "sync after restore failed"
echo "== database down → 450 at RCPT, filter defers (75)"
systemctl stop postgresql; sleep 7
r=$(smtp 25 "$FROM" "$RCPT" "$NONCE-x"); [[ "$r" == 450* ]] && ok "DB down: $r" || bad "DB down: $r"
printf 'Subject: %s\n\nx\n' "$NONCE-direct" | runuser -u mkmg -- $MKMG filter --direction in --queue-id CLAUDEVERIFY \
  -f "$FROM" -- "$RCPT"; rc=$?
[[ $rc -eq 75 ]] && ok "filter with DB down exits 75 (message stays queued)" || bad "filter rc=$rc"
systemctl start postgresql
for _ in $(seq 1 30); do runuser -u postgres -- psql -qtAc 'select 1' >/dev/null 2>&1 && break; sleep 1; done
sleep 6
r=$(smtp 25 "$FROM" "$RCPT" "$NONCE-after"); [[ "$r" == "250 250" ]] && ok "after DB start accepted again" || bad "after DB: $r"
sink_file "$NONCE-after" >/dev/null && ok "post-recovery message delivered" || bad "post-recovery message missing"

echo "== count: accepted 4 = in the sink 4, none stuck in the queue"
n=$(grep -rl -- "$NONCE" "$SINK" | wc -l); [[ "$n" -eq 4 ]] && ok "sink has 4 of 4" || bad "sink has $n of 4"
q=$(postqueue -j 2>/dev/null | grep -c -- "$NONCE"); [[ "$q" -eq 0 ]] && ok "queue: 0 test messages" || bad "queue: $q test messages"

echo "== cleanup"
cleanup && ok "stand restored" || bad "stand NOT restored (see above)"
left=$(echo "select count(*) from messages m where env_from like :'nonce' or exists (select 1 from recipients r where r.gw_id = m.gw_id and r.address like :'nonce');" \
  | runuser -u mkmg -- psql -qtA -d mkmg -v nonce="$NONCE%" 2>&1)
[[ "$left" == 0 ]] && ok "test rows removed" || bad "test rows left: $left"
[[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && ok "ad.servers as before" || bad "ad.servers changed"
echo "== result: $PASS passed, $FAIL failed"
((FAIL == 0))
