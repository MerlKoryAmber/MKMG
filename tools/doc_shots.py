"""Pictures for docs/guide: a console with made-up mail on this computer, photographed by a browser without a window.

    .venv\\Scripts\\python.exe -X utf8 tools\\doc_shots.py            all pictures → docs/guide/img
    .venv\\Scripts\\python.exe -X utf8 tools\\doc_shots.py rules user  only the names that start so
    .venv\\Scripts\\python.exe -X utf8 tools\\doc_shots.py --serve     only the console, on http://127.0.0.1:8791

Nothing real is in it: example.local, *.example, 10.0.0.x. Run it again when a page changes.
"""

from __future__ import annotations

import base64
import json
import platform
import random
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tests")]

import uvicorn  # noqa: E402
from sqlalchemy import create_engine, select  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from websockets.sync.client import connect  # noqa: E402

from console_support import PASSWORD, FakeHost  # noqa: E402
from gw import apikeys  # noqa: E402
from gw.db.models import AdAddress, AdSyncState, Audit, Base, Message, Recipient, Verdict  # noqa: E402
from gw.db.models_rejects import Reject  # noqa: E402
from gw.db.models_rules import AdOwner, Rule, RuleHit  # noqa: E402
from gw.quarantine import links  # noqa: E402
from gw.quarantine import store as qstore  # noqa: E402
from gw.quarantine.store import Vault  # noqa: E402
from gw.rules import store  # noqa: E402
from gw.settings import SettingsService  # noqa: E402
from gw.web import auth  # noqa: E402
from gw.web.app import create_app  # noqa: E402
from test_network import FakeNet  # noqa: E402
from test_preview import here as preview_here  # noqa: E402

OUT = ROOT / "docs" / "guide" / "img"
WEB, CDP = 8791, 8792
URL = f"http://127.0.0.1:{WEB}"
NAME = "mx.example.local"
BROWSERS = (
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    "/usr/bin/chromium",
    "/usr/bin/google-chrome",
)
PEOPLE = ("anna", "ivan", "olga", "petr", "sales", "info")
OWNER = "cn=anna,ou=people,dc=example,dc=local"

LETTER = """From: "Магазин «Осень»" <news@shop.example>
To: anna@example.local
Subject: x
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary=b

--b
Content-Type: text/html; charset=utf-8

<html><body style="font-family:Arial"><table width="100%" cellpadding="16"><tr><td>
<h2 style="color:#b03a2e">Скидки до 70 % на осеннюю коллекцию</h2>
<p>Только до воскресенья. <a href="https://shop.example/sale?u=1">Перейти в магазин</a></p>
<img src="https://shop.example/autumn.png" alt="Осенняя коллекция" width="300">
<p style="color:#777">Вы получили это письмо, потому что подписались на новости.</p></td></tr></table></body></html>
--b
Content-Type: text/csv; charset=utf-8
Content-Disposition: attachment; filename="price.csv"

Товар;Цена;Скидка
Куртка;12 900;70 %
Шарф;1 900;50 %
Ботинки;8 400;60 %
--b--
"""
# (subject, sender, client, kind of what happens, spam score, rule, how many)
MAIL = (
    ("Договор на подпись", "office@partner.example", "10.0.0.21", "delivered", 0.3, None, 26),
    ("Счёт № 1184", "billing@supplier.example", "10.0.0.22", "delivered", 0.9, None, 22),
    ("Протокол встречи", "maria@partner.example", "10.0.0.21", "delivered", -0.4, None, 19),
    ("Заявка с сайта", "robot@site.example", "10.0.0.23", "delivered", 1.6, None, 24),
    (
        "Скидки до 70 % на осеннюю коллекцию",
        "news@shop.example",
        "10.0.0.41",
        "quarantined",
        6.4,
        "Spam medium",
        5,
    ),
    ("Вы выиграли приз", "promo@lucky.example", "10.0.0.42", "quarantined", 8.1, "Spam medium", 6),
    ("Кредит за 5 минут", "bank@credit.example", "10.0.0.43", "blocked", 14.2, "Spam high", 11),
    (
        "Документы для бухгалтерии",
        "docs@unknown.example",
        "10.0.0.44",
        "attachment",
        2.2,
        "Dangerous attachments",
        3,
    ),
    ("Накладная", "scan@bad.example", "10.0.0.45", "virus", 1.1, "Virus", 2),
)


def seed(factory, vault: Vault, data: Path) -> dict[str, str]:
    rnd, now = random.Random(7), datetime.now(UTC)
    with factory() as s:
        store.import_rules(s, store.starter_text(), "install", apply=True)
        for name, role in (
            ("admin", "admin"),
            ("buh-audit", "audit"),
            ("support", "helpdesk"),
            ("mailman", "qmanager"),
        ):
            auth.add_user(s, name, role, PASSWORD, "admin")
        st = SettingsService(s)
        for k, v in (
            ("ui.default_language", "ru"),
            ("notify.language", "ru"),
            ("mail.hostname", NAME),
            ("mail.relay_domains", "example.local"),
            ("mail.inbound_next_hop", "[mail.example.local]:25"),
            ("ad.servers", "dc1.example.local"),
            ("ad.base_dn", "DC=example,DC=local"),
            ("ad.bind_user", "svc-example@example.local"),
            ("quarantine.public_url", f"https://{NAME}:8006"),
            ("quarantine.link_request", "on"),
            ("quarantine.preview_users", "on"),
            ("web.portal", "on"),
            ("syslog.host", "siem.example.local"),
            ("dkim.domains", "example.local"),
            ("notify.admin_address", "admin@example.local"),
            ("tls.domains", "partner.example=verify/encrypt"),
            ("dnsbl.sites", "zen.spamhaus.org=127.0.0.[2..11]*3 bl.spamcop.net*2"),
            ("dnsbl.threshold", 3),
        ):
            try:
                st.set(k, v, "web:admin")
            except ValueError as exc:
                print(f"setting {k}: {exc}")
        apikeys.create(s, "Service desk", "user", {"view", "release"}, "10.0.0.80", 365, "web:admin")
        s.add(AdOwner(dn=OWNER, sam="anna", upn="anna@example.local"))
        s.add_all(
            AdAddress(address=f"{p}@example.local", synced_at=now, owner_dn=OWNER if p == "anna" else None)
            for p in PEOPLE
        )
        s.add(
            AdSyncState(
                id=1,
                last_ok_at=now - timedelta(minutes=4),
                last_attempt_at=now - timedelta(minutes=4),
                address_count=len(PEOPLE),
            )
        )
        rules = {r.name: r for r in s.scalars(select(Rule))}
        letters = [m for m in MAIL for _ in range(m[-1])]
        rnd.shuffle(letters)
        for n, (subj, sender, ip, what, score, rule, _n) in enumerate(letters):
            at = now - timedelta(minutes=11 + 80 * n + rnd.randint(0, 60))
            to = "anna@example.local" if what == "quarantined" else f"{rnd.choice(PEOPLE)}@example.local"
            held = what in ("quarantined", "attachment", "virus")
            status = "quarantined" if held else what
            gw = f"gw-{at:%y%m%d}{n:04d}"
            raw = (
                LETTER.encode()
                if "Скидки" in subj
                else f"From: <{sender}>\nTo: <{to}>\nSubject: x\n\nЗдравствуйте!\n\nПодробности во вложении.\n".encode()
            )
            s.add(
                Message(
                    gw_id=gw,
                    received_at=at,
                    port=25,
                    direction="in",
                    client_ip=ip,
                    env_from=sender,
                    size=len(raw) + rnd.randint(900, 90000),
                    queue_id=f"4A{n:06X}",
                    outcome=status,
                    subject=subj,
                )
            )
            s.add(Recipient(gw_id=gw, address=to, status=status))
            s.flush()
            for src, res, sc in (
                ("antivirus", "virus" if what == "virus" else "clean", None),
                ("spam", "scored", score),
                ("spf", "pass" if score < 3 else "none", None),
                ("dkim", "pass" if score < 3 else "none", None),
                ("dmarc", "pass" if score < 3 else "none", None),
            ):
                s.add(Verdict(gw_id=gw, source=src, result=res, score=sc, at=at))
            r = rules.get(rule) or next(
                (x for k, x in rules.items() if rule and rule.split()[0].lower() in k.lower()), None
            )
            if r is not None:
                s.add(
                    RuleHit(
                        gw_id=gw,
                        recipient=to,
                        rule_id=r.id,
                        rule_name=r.name,
                        rule_version=r.version,
                        action="quarantine" if held else "block",
                        at=at,
                    )
                )
            if held:
                kind = {"quarantined": "spam"}.get(what, what)
                qstore.put(s, vault, gw, raw, [(to, kind)], sender, subj, score, now=at)
        for n, (why, code, ip, who, lst) in enumerate(
            (
                (
                    "Service unavailable; client [10.0.0.61] blocked using zen.spamhaus.org",
                    "550 5.7.1",
                    "10.0.0.61",
                    "sale@spam.example",
                    "zen.spamhaus.org",
                ),
                (
                    "Recipient address rejected: User unknown",
                    "550 5.1.1",
                    "10.0.0.62",
                    "robot@lists.example",
                    None,
                ),
                ("Relay access denied", "554 5.7.1", "10.0.0.63", "test@probe.example", None),
            )
        ):
            s.add(
                Reject(
                    at=now - timedelta(hours=2 + 5 * n),
                    service="postscreen" if lst else "in",
                    client_ip=ip,
                    sender=who,
                    recipient="nobody@example.local",
                    code=code,
                    reason=why,
                    dnsbl=lst,
                )
            )
        for n, (who, act, about) in enumerate(
            (
                ("login:admin", "login.ok", "admin"),
                ("login:support", "login.failed", "support"),
                ("login:mailman", "login.ok", "mailman"),
            )
        ):
            s.add(
                Audit(
                    at=now - timedelta(minutes=9 + 50 * n),
                    actor=who,
                    action=act,
                    object=about,
                    new_value=json.dumps({"client_ip": f"10.0.0.{70 + n}"}),
                )
            )
        s.commit()
        link = links.portal_url(st, vault.key, "anna@example.local").replace(f"https://{NAME}:8006", URL)
    data.mkdir(parents=True, exist_ok=True)
    day = now.astimezone().replace(hour=3, minute=7, second=0)
    (data / "backups.json").write_text(
        json.dumps(
            {
                "backups": [
                    {
                        "parts": {},
                        "name": f"mkmg-{day - timedelta(days=d):%Y%m%d-%H%M%S}.tgz",
                        "size": 48210 + 312 * d,
                        "created_at": (day - timedelta(days=d)).isoformat(),
                        "version": "0.8.0",
                    }
                    for d in range(4)
                ]
            }
        ),
        encoding="utf-8",
    )
    return {"link": link}


class Host(FakeHost):
    """The commands of the server; the network ones are answered by the network of the tests."""

    def __init__(self, tmp: Path) -> None:
        super().__init__()
        self.net = FakeNet(tmp / "nm")
        self.net.zone = "Europe/Moscow"

    def __call__(self, argv, **kw):
        tool = argv[0].rsplit("/", 1)[-1]
        if tool == "journalctl":
            t = f"{datetime.now():%Y-%m-%dT%H:%M}"
            log = (
                f"{t}:01+0300 mx postfix/smtpd[2101]: 4A000005: client=mail.credit.example[10.0.0.43]\n"
                f"{t}:02+0300 mx postfix/cleanup[2104]: 4A000005: message-id=<1184@credit.example>\n"
                f"{t}:04+0300 mx mkmg-filter[2107]: score=14.2 rule=Spam high action=block\n"
            )
            return subprocess.CompletedProcess(argv, 0, log, "")
        if tool == "postqueue" and "-j" in argv:
            line = {
                "queue_name": "deferred",
                "queue_id": "4ABCDEF123",
                "arrival_time": int(time.time()) - 5400,
                "message_size": 18230,
                "sender": "anna@example.local",
                "recipients": [
                    {
                        "address": "office@partner.example",
                        "delay_reason": "connect to mail.partner.example: Connection timed out",
                    }
                ],
            }
            return subprocess.CompletedProcess(argv, 0, json.dumps(line) + "\n", "")
        return (self.net if tool in ("nmcli", "hostnamectl", "timedatectl") else super().__call__)(argv, **kw)


def serve(tmp: Path) -> dict[str, str]:
    eng = create_engine(f"sqlite:///{tmp / 'u.db'}", connect_args={"check_same_thread": False, "timeout": 30})
    Base.metadata.create_all(eng)
    vault, host = Vault(tmp / "q", b"k" * 32), Host(tmp)
    platform.node = lambda: NAME  # not the name of this computer
    known = seed(sessionmaker(bind=eng, expire_on_commit=False), vault, tmp / "data")
    app = create_app(
        eng,
        vault=lambda: vault,
        console=True,
        data_dir=str(tmp / "data"),
        run=host,
        sendmail_run=host.sendmail,
        preview_ask=preview_here,
    )
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=WEB, log_level="error"))
    threading.Thread(target=server.run, daemon=True).start()
    while not server.started:
        time.sleep(0.1)
    return known


class Page:
    """One tab of a browser without a window, over its debugging protocol."""

    def __init__(self, profile: Path) -> None:
        exe = next(b for b in BROWSERS if Path(b).exists())
        self.proc = subprocess.Popen(
            [
                exe,
                "--headless=new",
                f"--remote-debugging-port={CDP}",
                "--no-first-run",
                f"--user-data-dir={profile}",
                "--hide-scrollbars",
                "--lang=ru",
                "about:blank",
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(100):
            try:
                tabs = json.load(urllib.request.urlopen(f"http://127.0.0.1:{CDP}/json", timeout=2))
                self.ws = connect(
                    next(t for t in tabs if t["type"] == "page")["webSocketDebuggerUrl"], max_size=None
                )
                break
            except (OSError, StopIteration):
                time.sleep(0.2)
        self.n = 0
        self.call("Page.enable")

    def call(self, method: str, **params):
        self.n += 1
        self.ws.send(json.dumps({"id": self.n, "method": method, "params": params}))
        while True:
            got = json.loads(self.ws.recv(timeout=30))
            if got.get("id") == self.n:
                if "error" in got:
                    raise RuntimeError(f"{method}: {got['error']}")
                return got["result"]

    def js(self, code: str):
        got = self.call("Runtime.evaluate", expression=code, awaitPromise=True, returnByValue=True)
        if "exceptionDetails" in got:
            raise RuntimeError(
                f"{code[:80]}: {got['exceptionDetails'].get('exception', {}).get('description')}"
            )
        return got["result"].get("value")

    def size(self, width: int, height: int, phone: bool = False) -> None:
        self.call(
            "Emulation.setDeviceMetricsOverride",
            width=width,
            height=height,
            deviceScaleFactor=2 if phone else 1,
            mobile=phone,
        )

    def go(self, path: str) -> None:
        self.call("Page.navigate", url=path if path.startswith("http") else URL + path)
        self.settle()

    def settle(self) -> None:
        time.sleep(0.4)
        for _ in range(60):
            if self.js("document.readyState") == "complete":
                break
            time.sleep(0.1)
        time.sleep(0.5)

    def shot(self, name: str) -> None:
        png = base64.b64decode(self.call("Page.captureScreenshot", format="png")["data"])
        (OUT / f"{name}.png").write_bytes(png)
        print(
            f"{name}.png {len(png) // 1024} KB  {self.js('location.pathname + location.search')}", flush=True
        )

    def login(self, name: str = "admin") -> None:
        self.call("Network.clearBrowserCookies")
        self.go("/login?lang=ru")
        self.js(f"""fetch('/login', {{method: 'POST', body: new URLSearchParams(
            {{name: '{name}', password: '{PASSWORD}', lang: 'ru'}})}}).then(r => r.status)""")

    def close(self) -> None:
        try:
            self.call("Browser.close")
            self.proc.wait(10)
        except Exception:  # noqa: BLE001 — it closes the connection before it answers
            self.proc.kill()


SHOTS: tuple[tuple[str, str, str], ...] = (  # name, path, what to do on the page before the picture
    ("dashboard", "/dashboard", ""),
    ("rules", "/rules", ""),
    (
        "rule-box",
        "/rules",
        "[...document.querySelectorAll('tr.row-link .row-open')].find("
        "e => /^\\s*Spam medium/i.test(e.textContent))?.click()",
    ),
    ("objects-who", "/objects/who", ""),
    ("objects-action", "/objects/action", ""),
    (
        "quarantine",
        "/quarantines/mail",
        "[...document.querySelectorAll('a[data-row]')].find(e => /Скидки/.test(e.textContent))?.click()",
    ),
    (
        "quarantine-attachment",
        "/quarantines/mail",
        "[...document.querySelectorAll('a[data-row]')].find("
        "e => /Скидки/.test(e.textContent))?.click(); new Promise(r => setTimeout(r, 1500)).then("
        "() => document.querySelector('.mbx-files a')?.click())",
    ),
    ("quarantine-virus", "/quarantines/virus", ""),
    ("tracking", "/tracking", ""),
    (
        "tracking-message",
        "/tracking",
        "[...document.querySelectorAll('tr.row-link')].find(e => /Кредит/.test(e.textContent))?.click()",
    ),
    (
        "tracking-card",
        "/tracking",
        "[...document.querySelectorAll('tr.row-link')].find("
        "e => /Кредит/.test(e.textContent))?.querySelector('a.quiet').click()",
    ),
    ("queues", "/queues", ""),
    ("services", "/admin?tab=services", ""),
    ("audit", "/audit", "document.querySelectorAll('h2')[1]?.scrollIntoView()"),
    ("relaying", "/config/mailproxy?tab=relaying", ""),
    ("domains", "/config/mailproxy?tab=domains", ""),
    ("dkim", "/config/mailproxy?tab=dkim", ""),
    ("tls", "/config/mailproxy?tab=tls", ""),
    ("limits", "/config/mailproxy?tab=senders", ""),
    ("dnsbl", "/config/mailproxy?tab=dnsbl", ""),
    ("spam", "/config/spam", ""),
    ("model", "/config/spam?tab=model", ""),
    ("quarantine-settings", "/config/spam?tab=quarantine", ""),
    ("letters", "/config/spam?tab=letters", ""),
    ("users", "/config/users", ""),
    ("ad", "/config/users?tab=ldap", ""),
    ("backup", "/config/backup", ""),
    ("syslog", "/config/syslog", ""),
    ("api", "/config/api", ""),
    ("import", "/config/import", ""),
    ("stats", "/stats", ""),
    ("stats-rejects", "/stats/rejects", ""),
)


LETTER_ROW = "[...document.querySelectorAll('a[data-row]')].find(e => /Скидки/.test(e.textContent))?.click()"
TALL = ("rules", "users", "api", "dkim", "syslog")


def main(argv: list[str]) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="claude-shots-"))
    try:
        known = serve(tmp)
        if "--serve" in argv:
            print(f"{URL}\n{known['link']}", flush=True)
            while True:
                time.sleep(60)
        OUT.mkdir(parents=True, exist_ok=True)
        want = [a for a in argv if not a.startswith("-")]

        def ok(name: str) -> bool:
            return not want or any(name.startswith(w) for w in want)

        page = Page(tmp / "browser")
        try:
            page.size(1280, 800)
            if ok("login"):
                page.go("/login?lang=ru")
                page.shot("login")
            page.login()
            for name, path, act in SHOTS:
                if ok(name):
                    page.size(1520 if name.startswith("tracking") else 1280, 1150 if name in TALL else 800)
                    page.go(path)
                    if act:
                        page.js(act)
                        page.settle()
                    page.js(
                        f"document.querySelectorAll('.mono, code').forEach(e => e.childElementCount || "
                        f"(e.textContent = e.textContent.replaceAll('{URL}', 'https://{NAME}:8006')))"
                    )
                    page.shot(name)
            if ok("user"):
                page.size(1280, 800)
                page.call("Network.clearBrowserCookies")
                page.go(known["link"])
                page.js(LETTER_ROW)
                page.settle()
                page.shot("user-quarantine")
                page.go("/portal/q")
                page.size(390, 780, phone=True)
                page.go("/portal/q")
                page.shot("user-phone")
                page.js(LETTER_ROW)
                page.settle()
                page.shot("user-phone-letter")
        finally:
            page.close()
    finally:
        time.sleep(1)
        shutil.rmtree(tmp, ignore_errors=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
