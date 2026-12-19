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
  for u in mkmg-clamd spamassassin; do systemctl is-active --quiet "$u" || systemctl start "$u"; done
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
HERE="$(cd "$(dirname "$0")" && pwd)"
TESTDATA="$HERE/testdata"; [[ -d "$TESTDATA" ]] || TESTDATA="$HERE/../testdata/eml"
# send_file HOST FROM RCPT FILE TAG → "<rcpt code> <data code>"; FILE=EICAR builds the test string on the fly
send_file() {
  python3 -I - "$@" <<'PY'
import smtplib, sys
host, sender, rcpt, path, tag = sys.argv[1:6]
if path == "EICAR":  # assembled here: the repository never stores the EICAR string
    data = (b"Subject: claude-verify EICAR\r\nFrom: <" + sender.encode() + b">\r\n\r\n"
            + b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*\r\n")
else:
    data = open(path, "rb").read()
data = data.replace(b"Subject: ", b"Subject: " + tag.encode() + b" ", 1)
s = smtplib.SMTP(host, 25, timeout=90)
s.ehlo("verify.example.org")
s.mail(sender)
code, _ = s.rcpt(rcpt)
res = "-"
if code < 300:
    res, _ = s.data(data)
s.quit()
print(code, res)
PY
}
in_hold() { postqueue -j 2>/dev/null | grep -- "$1" | grep -c '"queue_name": "hold"'; }
verdict() {  # verdict GW_ID SOURCE → result
  echo "select result from verdicts where gw_id = :'g' and source = :'s';" \
    | runuser -u mkmg -- psql -qtA -d mkmg -v g="$1" -v s="$2" 2>/dev/null
}
queue_ids() {  # queue ids of messages whose envelope mentions $1 (sender or recipient)
  postqueue -j 2>/dev/null | python3 -I -c 'import json,sys
for l in sys.stdin:
    if sys.argv[1] in l: print(json.loads(l)["queue_id"])' "$1"
}
gw_by_subject() {  # gw_id of a queued message whose Subject contains $1 (envelope does not carry it)
  local q
  for q in $(queue_ids "$NONCE"); do
    if postcat -hq "$q" 2>/dev/null | grep -q -- "^Subject: .*$1"; then
      postcat -hq "$q" | sed -n 's/^X-MKMG-ID: \(gw-[0-9a-z]*\).*/\1/p' | head -1; return
    fi
  done
}
outside_hold() { echo $(( $(postqueue -j 2>/dev/null | grep -c -- "$1") - $(in_hold "$1") )); }

echo "== listeners"
for p in 25 26 10040 8600 2526 5353 3310 783; do ss -Hltn "sport = :$p" | grep -q . && ok "port $p listening" || bad "port $p not listening"; done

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

echo "== stage 2: spam (GTUBE) → delivered with its score"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/gtube.eml" "$NONCE-gtube"); [[ "$r" == "250 250" ]] && ok "GTUBE accepted" || bad "GTUBE: $r"
if f=$(sink_file "$NONCE-gtube"); then
  s=$(sed -n 's/^X-MKMG-Spam-Score: //p' "$f" | head -1)
  python3 -c "import sys; sys.exit(0 if float('${s:-0}') >= 100 else 1)" && ok "GTUBE score $s" || bad "GTUBE score: ${s:-none}"
  [[ "$(verdict "$(gw_of "$f")" spam)" == scored ]] && ok "spam verdict stored" || bad "no spam verdict"
else bad "GTUBE not in the sink"; fi

echo "== stage 2: virus (EICAR) and broken MIME → held, not delivered"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" EICAR "$NONCE-eicar"); [[ "$r" == "250 250" ]] && ok "EICAR accepted into the queue" || bad "EICAR: $r"
r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/broken-mime.eml" "$NONCE-broken"); [[ "$r" == "250 250" ]] && ok "broken MIME accepted into the queue" || bad "broken: $r"
for _ in $(seq 1 60); do [[ $(in_hold "$NONCE") -ge 2 ]] && break; sleep 1; done
[[ $(in_hold "$NONCE") -eq 2 ]] && ok "hold queue: EICAR + broken MIME" || bad "hold queue has $(in_hold "$NONCE") of 2"
g=$(gw_by_subject "$NONCE-eicar"); [[ "$(verdict "$g" antivirus)" == virus ]] && ok "EICAR verdict: virus" || bad "EICAR verdict: $(verdict "$g" antivirus)"
g=$(gw_by_subject "$NONCE-broken"); [[ "$(verdict "$g" mime)" == broken ]] && ok "broken MIME verdict: broken" || bad "MIME verdict: $(verdict "$g" mime)"
grep -rlq -- "$NONCE-eicar\|$NONCE-broken" "$SINK" && bad "held message reached the sink" || ok "held messages not delivered"

echo "== stage 2: DKIM forgery → dkim=fail"
send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/dkim-bad.eml" "$NONCE-dkim" >/dev/null
f=$(sink_file "$NONCE-dkim") && grep -q '^X-MKMG-DKIM: fail' "$f" && ok "DKIM forgery: fail" || bad "DKIM forgery verdict"

echo "== stage 2: SPF fail from an outside address → 550 during SMTP"
IP=$(hostname -I | awk '{print $1}')
r=$(send_file "$IP" "$NONCE@example.com" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-spf"); [[ "$r" == 550* ]] && ok "SPF fail: $r" || bad "SPF fail: $r"

for svc in mkmg-clamd spamassassin; do
  echo "== stage 2: $svc down → message waits in the queue, delivered after recovery"
  systemctl stop "$svc"
  r=$(send_file 127.0.0.1 "$FROM" "$RCPT" "$TESTDATA/clean.eml" "$NONCE-$svc"); [[ "$r" == "250 250" ]] && ok "accepted while $svc down" || bad "$svc down: $r"
  sleep 8
  [[ $(outside_hold "$NONCE") -eq 1 ]] && ok "waiting in the queue (1 outside hold)" || bad "outside hold: $(outside_hold "$NONCE")"
  grep -rlq -- "$NONCE-$svc" "$SINK" && bad "delivered without the $svc check" || ok "not delivered without the check"
  systemctl start "$svc"
  for _ in $(seq 1 300); do ss -Hltn "sport = :$([[ $svc == mkmg-clamd ]] && echo 3310 || echo 783)" | grep -q . && break; sleep 1; done
  postqueue -f
  sink_file "$NONCE-$svc" >/dev/null && ok "delivered after $svc recovery" || bad "not delivered after $svc recovery"
done

echo "== count: accepted 8 = in the sink 8 + held 2, none else in the queue"
n=$(grep -rl -- "$NONCE" "$SINK" | wc -l); [[ "$n" -eq 8 ]] && ok "sink has 8 of 8" || bad "sink has $n of 8"
[[ $(in_hold "$NONCE") -eq 2 ]] && ok "held 2" || bad "held $(in_hold "$NONCE")"
q=$(outside_hold "$NONCE"); [[ "$q" -eq 0 ]] && ok "queue: 0 test messages outside hold" || bad "queue: $q test messages outside hold"

echo "== cleanup"
cleanup && ok "stand restored" || bad "stand NOT restored (see above)"
left=$(echo "select count(*) from messages m where env_from like :'nonce' or exists (select 1 from recipients r where r.gw_id = m.gw_id and r.address like :'nonce');" \
  | runuser -u mkmg -- psql -qtA -d mkmg -v nonce="$NONCE%" 2>&1)
[[ "$left" == 0 ]] && ok "test rows removed" || bad "test rows left: $left"
[[ "$(setting ad.servers)" == "$ORIG_AD_SERVERS" ]] && ok "ad.servers as before" || bad "ad.servers changed"
echo "== result: $PASS passed, $FAIL failed"
((FAIL == 0))
