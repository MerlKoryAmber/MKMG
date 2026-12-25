"""Shared helpers of the rule and quarantine tests (fixtures live in conftest.py)."""

from __future__ import annotations

from datetime import UTC, datetime

from gw.db.models import AdAddress
from gw.db.models_rules import AdGroupMember, AdOwner, ObjectGroup, ObjectItem, Rule
from gw.mail import checks
from gw.mail import filter as mfilter
from gw.mail.scanners import Result
from gw.rules import engine, store
from gw.rules import facts as F

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
SALES_DN = "cn=sales,ou=groups,dc=example,dc=local"


def facts(direction="in", score=None, av="clean", mime="ok", sender="a@example.org", body=b"hello\n",
          ctype="text/plain", filename=None, ip="192.0.2.7", subject="hi", at=None):
    disp = f'Content-Disposition: attachment; filename="{filename}"\n' if filename else ""
    raw = f"Subject: {subject}\nMIME-Version: 1.0\nContent-Type: {ctype}\n{disp}\n".encode() + body
    v = {"mime": F.Verdict(mime), "antivirus": F.Verdict(av),
         "spam": F.Verdict("scored", score) if score is not None else F.Verdict("not_checked")}
    return F.build(raw, direction, sender, ip, v, received_at=at)


def decide(session, f, rcpt="u@example.local"):
    return engine.evaluate(store.load(session), f, rcpt, store.DbDirectory(session))


def add_owner(session, address, dn, groups=()):
    session.add(AdAddress(address=address, synced_at=datetime.now(UTC), owner_dn=dn))
    session.merge(AdOwner(dn=dn, sam=dn.split(",")[0][3:], upn=address))
    for g in groups:
        session.add(AdGroupMember(group_dn=g, owner_dn=dn, group_name=g.split(",")[0][3:]))
    session.commit()


def ad_rule(session):
    """The rule that refuses recipients who are not in AD (ADR-0043)."""
    session.add(ObjectGroup(name="claude-ad", kind="who", items=[ObjectItem(type="ad_unknown", value=None)]))
    session.add(Rule(name="claude-ad", direction="in", priority=100, enabled=True,
                     body={"to": ["claude-ad"], "actions": ["block"]}))
    session.commit()


def services(av="clean", score=0.5):
    return checks.Services(
        clamav=lambda raw, t: Result("antivirus", av, detail="Eicar-Signature" if av == "virus" else None),
        spamassassin=lambda raw, t, m: Result("spam", "scored", score, "TEST"))


def env(*rcpts, direction="in", sender="a@example.org"):
    return mfilter.Envelope(direction=direction, queue_id="QX1", client_ip="192.0.2.7", sender=sender,
                            recipients=tuple(rcpts) or ("u@example.local",))


def run(factory, monkeypatch, vault, raw, e, sm=None, **kw):
    sm = sm or Sendmail()
    monkeypatch.setattr(mfilter.subprocess, "run", sm)
    rc = mfilter.run(factory, e, raw, emit=lambda _: None, services=services(**kw), vault=lambda: vault)
    return rc, sm

class Sendmail:
    def __init__(self, fail_on: int | None = None):
        self.calls: list[tuple[list[str], bytes]] = []
        self.fail_on = fail_on

    def __call__(self, cmd, input, **_):  # noqa: A002 — mirrors subprocess.run
        self.calls.append((cmd, input))
        rc = 75 if self.fail_on is not None and len(self.calls) == self.fail_on else 0
        return type("R", (), {"returncode": rc, "stderr": b"", "stdout": b""})()

    def rcpts(self):
        return [c[c.index("--") + 1:] for c, _ in self.calls]


SALES_RULES = """
groups:
  - {name: sales, kind: who, items: [{type: ad_group, value: sales}]}
  - {name: boss, kind: who, items: [{type: ad_user, value: boss}]}
  - {name: spam-low, kind: what, items: [{type: spam_score, value: {setting: spam.threshold_low}}]}
rules:
  - {name: Sales spam, direction: in, priority: 50, to: [sales], what: [spam-low], actions: [{type: quarantine, kind: spam}]}
  - {name: Boss tag, direction: both, priority: 40, to: [boss], actions: [{type: header, field: X-Boss, value: "yes __SCORE__"}]}
"""
