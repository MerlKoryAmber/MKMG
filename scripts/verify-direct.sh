#!/usr/bin/env bash
# Part of verify.sh (sourced): direct delivery by MX (ADR-0048). A lab never delivers directly, so a second Postfix
# runs with files of the same generator in a network of its own: only loopback, its DNS and three mail servers are
# made up here, nothing can leave the host. The Postfix of the gateway and its queue are not touched.
DIRECT_WAS=""
direct_back() {  # also from cleanup
  rm -rf /root/claude-verify-direct.??????
  [[ -n "$DIRECT_WAS" ]] || return 0
  $MKMG settings set mail.outbound_mode "$DIRECT_WAS" --actor claude-verify >/dev/null && $MKMG postfix apply >/dev/null || return 1
  DIRECT_WAS=""
}

direct_section() {
  echo "== direct delivery to the servers of the recipients (ADR-0048)"
  local dir line n=0
  dir=$(mktemp -d /root/claude-verify-direct.XXXXXX)
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=claude-verify \
    -keyout "$dir/key.pem" -out "$dir/crt.pem" 2>/dev/null
  cat > "$dir/world.py" <<'PY'
"""DNS on 127.0.0.1:53 and mail servers: 127.0.0.2:25 with TLS, 127.0.0.3:25 without, 127.0.0.4:2526 our next hop."""
import socket, socketserver, ssl, struct, sys, threading
where = sys.argv[1]
MX = {"partner": 2, "secure": 2, "route": 2, "plain": 3, "strict": 3, "down": 9}
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f"{where}/crt.pem", f"{where}/key.pem")

def wire(name): return b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\0"

class Dns(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        labels, i = [], 12
        while data[i]:
            labels.append(data[i + 1:i + 1 + data[i]].decode().lower()); i += data[i] + 1
        kind, question, body, code = struct.unpack("!H", data[i + 1:i + 3])[0], data[12:i + 5], b"", 0
        if labels[-2:] != ["example", "org"]: code = 2  # SERVFAIL: DNS does not work for this domain
        elif labels[0] == "mx" and kind == 1: body = socket.inet_aton(f"127.0.0.{MX[labels[1]]}")
        elif labels[0] in MX and kind == 15: body = struct.pack("!H", 10) + wire("mx." + ".".join(labels))
        answer = b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(body)) + body if body else b""
        sock.sendto(data[:2] + struct.pack("!HHHHH", 0x8180 | code, 1, bool(body), 0, 0) + question + answer, self.client_address)

class Mail(socketserver.BaseRequestHandler):
    def handle(self):
        sock, tls, me = self.request, False, self.server.server_address[0][-1]
        f = sock.makefile("rb")
        def say(t): sock.sendall(t.encode() + b"\r\n")
        say("220 claude-verify ESMTP")
        while line := f.readline():
            word = line[:4].upper()
            if word == b"EHLO": say("250-claude-verify\r\n250 STARTTLS" if me == "2" and not tls else "250 claude-verify")
            elif word == b"STAR":
                say("220 go"); sock = ctx.wrap_socket(sock, server_side=True); f, tls = sock.makefile("rb"), True
            elif word == b"RCPT":
                with open(f"{where}/mail", "a") as out: out.write(f"{me} {'tls' if tls else 'open'} {line.decode().split('<')[1].split('>')[0]}\n")
                say("250 ok")
            elif word == b"DATA":
                say("354 go")
                while f.readline() not in (b".\r\n", b""): pass
                say("250 ok")
            elif word == b"QUIT": say("221 bye"); return
            else: say("250 ok")

class Tcp(socketserver.ThreadingTCPServer): allow_reuse_address = daemon_threads = True
for at in (("127.0.0.2", 25), ("127.0.0.3", 25), ("127.0.0.4", 2526)):
    threading.Thread(target=Tcp(at, Mail).serve_forever, daemon=True).start()
socketserver.ThreadingUDPServer(("127.0.0.1", 53), Dns).serve_forever()
PY
  cat > "$dir/render.py" <<'PY'
import sys
from pathlib import Path
from gw.mail import postfix
ms = postfix.MailSettings(hostname="gw.example.org", relay_domains=("example.local",), trusted_networks=("127.0.0.0/8",),
    inbound_next_hop="[127.0.0.4]:2526", outbound_next_hop="[127.0.0.9]:2526", message_size_limit_mb=10, conn_count_limit=50,
    conn_rate_limit=100, message_rate_limit=100, dnsbl_sites=(), dnsbl_threshold=0, port_in=465, port_out=587,
    transports=(("route.example.org", "[127.0.0.4]:2526"),),
    tls_out=(("secure.example.org", "encrypt"), ("strict.example.org", "encrypt")), outbound_direct=True)
for name, body in postfix.render(ms, ms.hostname).items():
    (Path(sys.argv[1]) / name).write_text(body)
PY
  cat > "$dir/run.sh" <<'SH'
D=$1; PY=/opt/mkmg/current/venv/bin/python
mount --make-rprivate /; ip link set lo up
like() { mkdir -p "$2"; chown --reference="$1" "$2"; chmod --reference="$1" "$2"; chcon --reference="$1" "$2" 2>/dev/null; }
cp -a /etc/postfix "$D/etc"; $PY -I "$D/render.py" "$D/etc" || { echo "FAIL  direct: files not rendered"; exit; }
like /var/lib/postfix "$D/data"; like /var/spool/postfix "$D/spool"
for d in /var/spool/postfix/*/; do like "$d" "$D/spool/$(basename "$d")"; done
echo "nameserver 127.0.0.1" > "$D/resolv"; chcon --reference=/etc/resolv.conf "$D/resolv" 2>/dev/null
for m in etc:/etc/postfix spool:/var/spool/postfix data:/var/lib/postfix resolv:/etc/resolv.conf; do
  mount --bind "$D/${m%%:*}" "${m#*:}" || { echo "FAIL  direct: ${m#*:} not covered, nothing sent"; exit; }
done
python3 -I "$D/world.py" "$D" 2>"$D/log" &
sleep 1; postfix start 2>&1 | tail -2 > "$D/start"
[[ $(ip -o link | wc -l) == 1 ]] || { echo "FAIL  direct: the network is not isolated"; exit; }
to=(u@partner.example.org u@secure.example.org u@plain.example.org u@strict.example.org u@down.example.org u@nodns.example.net u@example.local u@route.example.org)
for a in "${to[@]}"; do printf 'From: <s@example.local>\nTo: <%s>\nSubject: claude-verify direct\n\nbody\n' "$a" | sendmail.postfix -f s@example.local "$a"; done
waits() { postqueue -j | python3 -I -c 'import json, sys
print(*sorted(x["address"] for l in sys.stdin for x in json.loads(l)["recipients"] if x.get("delay_reason")))'; }
for _ in $(seq 40); do [[ $(wc -l < "$D/mail") -ge 5 && $(waits | wc -w) -ge 3 ]] && break; sleep 1; done 2>/dev/null
got() { grep -qxF "$1" "$D/mail" && echo "PASS  direct: $2" || echo "FAIL  direct: $2: $(tr '\n' ';' < "$D/mail") $(cat "$D/log" "$D/start")"; }
got "2 tls u@partner.example.org" "delivered to the server from MX, over TLS when it can"
got "3 open u@plain.example.org" "a server without TLS gets the mail too"
got "2 tls u@secure.example.org" "a domain that needs TLS goes by MX over TLS"
got "4 open u@example.local" "our domain goes to the inbound next hop"
got "4 open u@route.example.org" "a domain with a route goes by the route, not by MX"
w=$(waits); [[ "$w" == "u@down.example.org u@nodns.example.net u@strict.example.org" ]] \
  && echo "PASS  direct: no server, no DNS, no required TLS: the messages wait" || echo "FAIL  direct: waiting: $w"
[[ $(wc -l < "$D/mail") == 5 ]] && echo "PASS  direct: 8 sent, 5 delivered, 3 wait" || echo "FAIL  direct: delivered $(wc -l < "$D/mail") of 5"
postfix stop 2>/dev/null
SH
  while IFS= read -r line; do
    case "$line" in PASS*) ok "${line#PASS  }"; n=$((n + 1)) ;; FAIL*) bad "${line#FAIL  }" ;; esac
  done < <(timeout 120 unshare -mnpf --mount-proc --kill-child bash "$dir/run.sh" "$dir" 2>&1)
  ((n == 7)) || bad "direct: $n checks of 7 passed"
  systemctl is-active --quiet postfix && ok "direct: the Postfix of the gateway runs on" || bad "direct: postfix of the gateway"
  DIRECT_WAS=$(setting mail.outbound_mode)
  $MKMG settings set mail.outbound_mode direct --actor claude-verify >/dev/null; $MKMG postfix apply >/dev/null
  [[ "$(postconf -h default_transport)" == "smtp:$(setting mail.outbound_next_hop)" ]] \
    && ok "direct: not in force on a lab, mail goes to the next hop" || bad "direct on a lab: $(postconf -h default_transport)"
  direct_back && ok "direct: the setting is back" || bad "direct: the setting is NOT back"
}
