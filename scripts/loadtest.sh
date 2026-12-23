#!/usr/bin/env bash
# MK MG load run (stage 8b, ADR-0016 п. 7) on a LAB host with the test sink. Never on production.
#
#   loadtest.sh --rcpt EXISTING@DOMAIN [--rate 20] [--seconds 60] [--conn 10]
#
# Offers RATE messages a second for SECONDS through port 25 (CONN parallel SMTP sessions), then waits for the
# queue to drain. Raw numbers: offered / accepted / refused / delivered to the sink, accept rate, end-to-end
# delivery rate (first accept → last delivery), queue peak, and whether every accepted message arrived.
set -uo pipefail
cd /
RCPT=""; RATE=20; SECS=60; CONN=10
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rcpt) RCPT="${2:?}"; shift 2 ;; --rate) RATE="${2:?}"; shift 2 ;;
    --seconds) SECS="${2:?}"; shift 2 ;; --conn) CONN="${2:?}"; shift 2 ;;
    *) echo "unknown: $1" >&2; exit 2 ;;
  esac
done
[[ $EUID -eq 0 && -n "$RCPT" ]] || { echo "run as root: loadtest.sh --rcpt user@domain" >&2; exit 2; }
systemctl is-active --quiet mkmg-test-sink || { echo "test sink not running: lab hosts only" >&2; exit 2; }
SINK=/var/lib/mkmg-sink
TAG="claude-load-$(date +%s)-$RANDOM"
export PORT_IN; PORT_IN=$(/opt/mkmg/current/venv/bin/mkmg settings get mail.port_in)
db() { runuser -u mkmg -- psql -qtA -d mkmg -c "$1"; }
qcount() { postqueue -j 2>/dev/null | grep -c -- "$TAG" || true; }
cleanup() {
  postqueue -j 2>/dev/null | python3 -I -c 'import json,sys
for l in sys.stdin:
    m = json.loads(l)
    if sys.argv[1] in json.dumps(m): print(m["queue_id"])' "$TAG" | xargs -r -n1 postsuper -d >/dev/null 2>&1
  grep -rl -- "$TAG" "$SINK" 2>/dev/null | xargs -r rm -f
  db "delete from actions_log where gw_id in (select gw_id from messages where env_from like '$TAG%');
      delete from messages where env_from like '$TAG%';" >/dev/null 2>&1
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM

echo "== load: $RATE msg/s for $SECS s, $CONN sessions, to $RCPT (cpu $(nproc), mem $(free -m | awk '/Mem/{print $2}') MB)"
START=$(date +%s.%N)
read -r offered acc refused first last < <(python3 -I - "$TAG" "$RCPT" "$RATE" "$SECS" "$CONN" <<'PY'
import smtplib, sys, threading, time
tag, rcpt, rate, secs, conn = sys.argv[1], sys.argv[2], float(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5])
total = int(rate * secs)
lock = threading.Lock()
state = {"next": 0, "acc": 0, "ref": 0, "first": None, "last": None}
t0 = time.time()
body = ("synthetic load test line\r\n" * 80).encode()  # ~2 KB

def worker():
    s = None
    while True:
        with lock:
            i = state["next"]
            if i >= total:
                break
            state["next"] += 1
        due = t0 + i / rate
        if due > time.time():
            time.sleep(due - time.time())
        sender = f"{tag}-{i}@example.org"
        msg = f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {tag}-{i}\r\n\r\n".encode() + body
        try:
            if s is None:
                s = smtplib.SMTP("127.0.0.1", int(__import__("os").environ["PORT_IN"]), timeout=120); s.ehlo("load.example.org")
            s.sendmail(sender, [rcpt], msg)
            with lock:
                state["acc"] += 1; now = time.time()
                state["first"] = state["first"] or now; state["last"] = now
        except (OSError, smtplib.SMTPException):
            with lock:
                state["ref"] += 1
            try:
                s and s.close()
            except OSError:
                pass
            s = None
    if s is not None:
        try:
            s.quit()
        except (OSError, smtplib.SMTPException):
            pass

threads = [threading.Thread(target=worker) for _ in range(conn)]
for t in threads: t.start()
for t in threads: t.join()
print(total, state["acc"], state["ref"], state["first"] or 0, state["last"] or 0)
PY
)
peak=0; deadline=$(( $(date +%s) + 900 ))
while :; do
  q=$(qcount); (( q > peak )) && peak=$q
  d=$(grep -rl -- "Subject: $TAG" "$SINK" 2>/dev/null | wc -l)
  [[ "$q" -eq 0 && "$d" -ge "$acc" ]] && break
  (( $(date +%s) > deadline )) && break
  sleep 2
done
END=$(date +%s.%N)
d=$(grep -rl -- "Subject: $TAG" "$SINK" 2>/dev/null | wc -l)
python3 -I - "$offered" "$acc" "$refused" "$first" "$last" "$START" "$END" "$d" "$peak" "$(qcount)" <<'PY'
import sys
offered, acc, ref = map(int, sys.argv[1:4]); first, last, start, end = map(float, sys.argv[4:8])
d, peak, q = map(int, sys.argv[8:11])
send_s = max(last - first, 1e-9); e2e = max(end - first, 1e-9)
print(f"offered {offered}, accepted {acc}, refused {ref}, delivered {d}, queue now {q}, queue peak {peak}")
print(f"accept rate {acc / send_s:.1f} msg/s over {send_s:.0f} s; end-to-end {d / e2e:.1f} msg/s "
      f"(first accept → last delivery {e2e:.0f} s)")
print("RESULT", "OK: every accepted message delivered" if d == acc and q == 0 else f"LOST OR STUCK: {acc - d}")
sys.exit(0 if d == acc and q == 0 else 1)
PY
rc=$?
exit $rc
