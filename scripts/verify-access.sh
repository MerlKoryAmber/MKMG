#!/usr/bin/env bash
# Part of verify.sh (sourced): TLS per domain, senders without checks on receipt, the limit for one sender, the
# second factor of the console (ADR-0044 – 0047). MK 2FA and the server of a partner are stood in for by two small
# programs on loopback addresses. What was set before the run comes back by access_back (also from cleanup).
AC_KEYS=(tls.domains tls.domains.comments smtp.skip_senders smtp.skip_senders.comments mail.transports out.sender_limit out.sender_limit_minutes
  out.sender_limit_action out.sender_limit_notice out.sender_limit_skip notify.admin_address mfa.url mfa.ca)
AC_DIR=""; AC_PIDS=(); declare -A AC_WAS

access_back() {  # 0: everything is as it was
  local k bad=0
  [[ -n "$AC_DIR" ]] || return 0
  for k in "${AC_PIDS[@]}"; do kill "$k" 2>/dev/null; done
  for k in "${AC_KEYS[@]}"; do
    [[ "$(setting "$k")" == "${AC_WAS[$k]}" ]] || $MKMG settings set "$k" "${AC_WAS[$k]}" --actor claude-verify >/dev/null
    [[ "$(setting "$k")" == "${AC_WAS[$k]}" ]] || bad=1
  done
  cp -p "$AC_DIR/mfa.secret" /etc/mkmg/mfa.secret || bad=1
  sqlv "delete from sender_blocks where sender like :'a' || '%';" "${NONCE,,}" >/dev/null
  $MKMG users set claude-verify-admin --no-second-factor --actor claude-verify >/dev/null 2>&1
  $MKMG postfix apply >/dev/null 2>&1 || bad=1
  rm -rf "$AC_DIR"; AC_DIR=""
  return $bad
}

ac_set() { $MKMG settings set "$1" "$2" --actor claude-verify >/dev/null || bad "setting $1"; }

ac_smtp() {  # host port sender recipient subject tls(0|1) → the first refusal, or 250
  python3 -I - "$@" <<'PY'
import smtplib, ssl, sys
host, port, sender, rcpt, subj, tls = sys.argv[1:7]
s = smtplib.SMTP(host, int(port), timeout=60); s.ehlo("verify.example.org")
if tls == "1":
    ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
    s.starttls(context=ctx); s.ehlo("verify.example.org")
s.mail(sender)
code, text = s.rcpt(rcpt)
if code == 250:
    code, text = s.data(f"From: <{sender}>\r\nTo: <{rcpt}>\r\nSubject: {subj}\r\n\r\nbody\r\n".encode())
print(code, text.decode(errors="replace").replace("\n", " "))
s.quit()
PY
}

access_section() {
  local k r id codes page ac="${NONCE,,}" dom="tls-$RANDOM.example.org" own jar tok url
  echo "== TLS per domain, senders without checks, limit for a sender, second factor (ADR-0044 – 0047)"
  AC_DIR=$(mktemp -d /root/claude-verify-access.XXXXXX)
  for k in "${AC_KEYS[@]}"; do AC_WAS[$k]=$(setting "$k"); done
  cp -p /etc/mkmg/mfa.secret "$AC_DIR/mfa.secret"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=claude-verify \
    -addext "subjectAltName=IP:127.0.0.1,DNS:claude-verify.example.org" -keyout "$AC_DIR/key.pem" -out "$AC_DIR/crt.pem" 2>/dev/null
  cat > "$AC_DIR/servers.py" <<'PY'
"""A mail server with STARTTLS (127.0.0.2:587) and MK 2FA (127.0.0.1:8543)."""
import http.server, json, os, socketserver, ssl, sys, threading
where = sys.argv[1]
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{where}/crt.pem", f"{where}/key.pem")

class Mail(socketserver.BaseRequestHandler):
    def handle(self):
        sock, tls = self.request, False
        f = sock.makefile("rb")
        def say(t): sock.sendall(t.encode() + b"\r\n")
        say("220 claude-verify.example.org ESMTP")
        while line := f.readline():
            word = line[:4].upper()
            if word == b"EHLO": say("250-claude-verify\r\n250 STARTTLS" if not tls else "250 claude-verify")
            elif word == b"STAR":
                say("220 go"); sock = ctx.wrap_socket(sock, server_side=True); f, tls = sock.makefile("rb"), True
            elif word == b"RCPT":
                with open(f"{where}/mail", "a") as out: out.write(f"{'tls' if tls else 'open'} {line.decode().strip()}\n")
                say("250 ok")
            elif word == b"DATA":
                say("354 go")
                while f.readline() not in (b".\r\n", b""): pass
                say("250 ok")
            elif word == b"QUIT": say("221 bye"); return
            else: say("250 ok")

class Mfa(http.server.BaseHTTPRequestHandler):
    items = {}
    def answer(self, code, body):
        data = json.dumps(body).encode()
        self.send_response(code); self.send_header("Content-Length", str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self): self.work({})
    def do_POST(self): self.work(json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}"))
    def work(self, body):
        if self.headers["Authorization"] != "Bearer mfa_claude-verify": return self.answer(401, {"error": {"code": "unauthorized"}})
        parts = self.path.removeprefix("/api/v1/mfa/challenges").strip("/").split("/")
        if parts == [""]:
            cid = f"c{len(self.items)}"; self.items[cid] = {**body, "status": "pending_push"}
            return self.answer(201, {"challenge_id": cid, "status": "pending_push", "poll_after_ms": 2000})
        it = self.items.get(parts[0])
        if it is None: return self.answer(404, {"error": {"code": "not_found"}})
        if len(parts) == 1 and it["status"] == "pending_push" and os.path.exists(f"{where}/yes"): it["status"] = "approved"
        if len(parts) == 1 and it["status"] == "pending_push" and os.path.exists(f"{where}/no"): it["status"] = "denied"
        if parts[1:] == ["consume"]: it["status"] = "consumed"
        self.answer(200, {k: it.get(k) for k in ("status", "username", "context")})
    def log_message(self, *a): pass

class Server(socketserver.ThreadingTCPServer): allow_reuse_address = daemon_threads = True
web = http.server.ThreadingHTTPServer(("127.0.0.1", 8543), Mfa); web.socket = ctx.wrap_socket(web.socket, server_side=True)
threading.Thread(target=web.serve_forever, daemon=True).start()
Server(("127.0.0.2", 587), Mail).serve_forever()
PY
  python3 -I "$AC_DIR/servers.py" "$AC_DIR" 2>"$AC_DIR/log" & AC_PIDS+=($!)

  # --- TLS: a partner with TLS, the same with an unknown certificate, a server without TLS (the sink)
  ac_set mail.transports "a.$dom=[127.0.0.2]:587 b.$dom=[127.0.0.2]:587 c.$dom=[127.0.0.1]:2526"
  ac_set tls.domains "a.$dom=encrypt/none b.$dom=verify/none c.$dom=encrypt/none in.$dom=none/encrypt"
  $MKMG postfix apply >/dev/null && ok "postfix apply with TLS per domain" || bad "postfix apply"
  [[ "$(postmap -q "a.$dom" texthash:/etc/postfix/mkmg_transport) $(postmap -q "b.$dom" texthash:/etc/postfix/mkmg_transport)" \
     == "mkmg-relay-tls:[127.0.0.2]:587 mkmg-relay-tlsv:[127.0.0.2]:587" ]] && ok "routes with TLS rendered" || bad "routes with TLS"
  for k in a b c; do r=$(ac_smtp 127.0.0.1 "$PORT_OUT" "$ac-$k@$OURDOM" "u@$k.$dom" "$NONCE-tls-$k" 0); [[ "$r" == 250* ]] || bad "not taken: $k $r"; done
  for _ in $(seq 1 40); do r=$(postqueue -j | python3 -I -c 'import json, sys
for line in sys.stdin:
    for x in json.loads(line)["recipients"]:
        if x["address"].endswith("." + sys.argv[1]) and x.get("delay_reason"): print(x["address"][2], x["delay_reason"])' "$dom" | sort)
    [[ $(wc -l <<<"$r") -ge 2 && -s "$AC_DIR/mail" ]] && break; sleep 1; done
  [[ "$(cat "$AC_DIR/mail")" == "tls RCPT TO:<u@a.$dom>"* && $(wc -l < "$AC_DIR/mail") == 1 ]] && ok "encrypt: delivered over TLS" || bad "encrypt: $(cat "$AC_DIR/mail" "$AC_DIR/log")"
  grep -q '^b .*not verified' <<<"$r" && ok "verify: an unknown certificate, the message waits" || bad "verify: $r"
  grep -qi '^c .*TLS is required' <<<"$r" && ! grep -rlq -- "$NONCE-tls-c" "$SINK" && ok "encrypt: a server without TLS, the message waits" || bad "no TLS: $r"
  sleep 6
  r="$(ac_smtp 127.0.0.1 "$PORT_IN" "$ac@in.$dom" "$RCPT" "$NONCE-tls-in" 0 | cut -c1-3) $(ac_smtp 127.0.0.1 "$PORT_IN" "$ac@in.$dom" "$RCPT" "$NONCE-tls-in" 1 | cut -c1-3)"
  [[ "$r" == "450 250" ]] && ok "incoming: 450 without TLS, taken with it" || bad "incoming TLS: $r"
  ac_set tls.domains ""; $MKMG postfix apply >/dev/null
  for id in $(postqueue -j | python3 -I -c 'import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if any(x["address"].endswith("." + sys.argv[1]) for x in m["recipients"]): print(m["queue_id"])' "$dom"); do postqueue -i "$id"; done
  sink_file "$NONCE-tls-c" >/dev/null && ok "without the requirement the waiting message goes out" || bad "the waiting message did not go"

  # --- senders without checks: example.org says "no server sends for us", our own address is not a trusted one
  own=$(hostname -I | awk '{print $1}')
  ac_set smtp.skip_senders "$ac-known@example.org"; $MKMG postfix apply >/dev/null; sleep 6
  r="$(ac_smtp "$own" "$PORT_IN" "$ac-other@example.org" "$RCPT" "$NONCE-skip" 0) | $(ac_smtp "$own" "$PORT_IN" "$ac-known@example.org" "$RCPT" "$NONCE-skip" 0)"
  [[ "$r" == "550 5.7.23"*" | 250"* ]] && ok "SPF refuses a sender, not the one in the list" || bad "senders without checks: $r"
  [[ "$(postmap -q "$ac-known@example.org" regexp:/etc/postfix/mkmg_skip_senders)" == OK && -z "$(postmap -q "x$ac-known@example.org" regexp:/etc/postfix/mkmg_skip_senders)" ]] \
    && ok "the list in Postfix takes the whole address" || bad "mkmg_skip_senders"
  r=$(ac_smtp "$own" "$PORT_IN" "$ac-known@example.org" "u@relay.example.net" x 0); [[ "$r" == 5* ]] && ok "the list opens no relay" || bad "relay by the list: $r"

  # --- the limit for one sender
  ac_set notify.admin_address "$NONCE-lim@example.org"; ac_set out.sender_limit_notice on; ac_set out.sender_limit_skip ""
  ac_set out.sender_limit_minutes 60; ac_set out.sender_limit_action delay; ac_set out.sender_limit 2; sleep 6
  codes=""; for k in 1 2 3; do codes+="$(ac_smtp 127.0.0.1 "$PORT_OUT" "$ac-d@$OURDOM" "claude-ext@example.org" "$NONCE-lim-$k" 0 | cut -c1-3) "; done
  ac_set out.sender_limit_action block; sleep 6
  for k in 1 2 3 4; do codes+="$(ac_smtp 127.0.0.1 "$PORT_OUT" "$ac-b@$OURDOM" "claude-ext@example.org" "$NONCE-lim-$k" 0 | cut -c1-3) "; done
  [[ "$codes" == "250 250 450 250 250 550 550 " ]] && ok "limit: delay 450, block 550" || bad "limit: $codes"
  systemctl start mkmg-senders.service; r=$(sink_file "$NONCE-lim@example.org"); sleep 3
  [[ -n "$r" && $(grep -rl -- "$NONCE-lim@example.org" "$SINK" | wc -l) == 2 ]] && ok "the administrator is told once for each sender" || bad "messages: $(journalctl -u mkmg-senders.service -n 3 -o cat --no-pager)"
  jar="$AC_DIR/jar"; c_login "$jar" claude-verify-admin "$CPW" >/dev/null; tok=$(csrf_of "$jar" "/config/mailproxy?tab=senders")
  curl -sk -b "$jar" -o /dev/null -d "csrf=$tok" --data-urlencode "sender=$ac-b@$OURDOM" "$CB/config/mailproxy/unblock"; sleep 6
  r=$(ac_smtp 127.0.0.1 "$PORT_OUT" "$ac-b@$OURDOM" "claude-ext@example.org" "$NONCE-lim-5" 0); [[ "$r" == 250* ]] && ok "unblocked in the console" || bad "unblock: $r"

  # --- the second factor
  url=https://127.0.0.1:8543
  ac_set mfa.ca "$(cat "$AC_DIR/crt.pem")"; ac_set mfa.url "$url"
  curl -sk -b "$jar" -o /dev/null -d "csrf=$tok" -d action=mfa_secret -d secret=mfa_claude-verify "$CB/config/users?tab=mfa"
  for _ in $(seq 1 30); do grep -qx mfa_claude-verify /etc/mkmg/mfa.secret && break; sleep 1; done
  [[ "$(stat -c '%U:%G %a' /etc/mkmg/mfa.secret)" == "root:mkmg 640" ]] && ok "the secret is stored: root:mkmg 640" || bad "mfa.secret: $(stat -c '%U:%G %a' /etc/mkmg/mfa.secret)"
  page=$(curl -sk -b "$jar" -d "csrf=$tok" -d action=mfa_check "$CB/config/users?tab=mfa"); grep -q "are right" <<<"$page" && ok "the connection is checked" || bad "check of the connection"
  r=$(curl -sk -b "$jar" -o /dev/null -w '%{http_code}' -d "csrf=$tok" -d action=update -d name=claude-verify-admin -d role=admin -d enabled=1 -d second_factor=1 "$CB/config/users")
  [[ "$r" == 303 ]] && ok "the second factor is on for an account" || bad "second factor on: $r"
  second() {  # a new sign-in → codes of: a page of the console, step two, the page of the console again
    rm -f "$jar"; [[ "$(c_login "$jar" claude-verify-admin "$CPW")" == 303 ]] || echo "login refused"
    curl -sk -b "$jar" -c "$jar" -o /dev/null -w '%{http_code} ' "$CB/dashboard"
    curl -sk -b "$jar" -c "$jar" -o /dev/null -w '%{http_code} ' "$CB/login/second"
    curl -sk -b "$jar" -o /dev/null -w '%{http_code}' "$CB/dashboard"
  }
  r=$(second); [[ "$r" == "303 200 303" ]] && ok "the password alone does not let in" || bad "step two waits: $r"
  touch "$AC_DIR/no"; r=$(second); rm -f "$AC_DIR/no"; [[ "$r" == "303 401 303" ]] && ok "denied in MK 2FA: no way in" || bad "denied: $r"
  touch "$AC_DIR/yes"; r=$(second); [[ "$r" == "303 303 200" ]] && ok "confirmed in MK 2FA: signed in" || bad "confirmed: $r"
  kill "${AC_PIDS[0]}"; sleep 1; rm -f "$jar"
  r=$(c_login "$jar" claude-verify-admin "$CPW"); [[ "$r" == 503 ]] && ok "MK 2FA is down: the sign-in is closed" || bad "MK 2FA down: $r"
  $MKMG users set claude-verify-admin --no-second-factor --actor claude-verify >/dev/null
  r=$(c_login "$jar" claude-verify-admin "$CPW"); [[ "$r" == 303 ]] && ok "turned off on the server: the password is enough" || bad "turned off: $r"
  access_back && ok "settings of this section are back" || bad "settings of this section are NOT back"
}
