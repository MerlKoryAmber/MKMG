"""Runs the stage 2 checks for one message and decides what the filter does before rules exist.

Until the rules stage (3) the only decision here is the safe one from the plan agreed 19.12.2026:
a virus or a broken MIME structure → the message is put on HOLD in the Postfix queue (not delivered,
not lost; released with ``postsuper -H``). Everything else passes with verdict headers.
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import delete
from sqlalchemy.orm import Session

from gw.db.models import Verdict
from gw.mail import archive, dmarc, dnsbl, kam, sa_rules, scanners
from gw.mail.scanners import Result
from gw.mail.spf import in_networks
from gw.settings import SettingsService
from gw.settings.validators import items


@dataclass(frozen=True)
class CheckConfig:
    antivirus: bool
    spam: bool
    spam_max_bytes: int
    timeout: float
    spf: bool
    spf_skip: tuple[str, ...]
    mime_max_parts: int = 500
    mime_max_depth: int = 20
    dnsbl_sites: tuple[dnsbl.Site, ...] = ()
    dnsbl_mark: int = 0  # lower threshold (ADR-0020); 0: the filter does not ask the lists
    dnsbl_timeout: float = 10.0  # all lists of one message, seconds
    dmarc: bool = False  # ADR-0021
    dmarc_timeout: float = 10.0  # all DNS lookups of one message, seconds
    kam: bool = False  # the second SpamAssassin with the KAM rules (ADR-0022): shadow or on
    kam_timeout: float = 20.0
    kam_scores: str = ""  # own scores: of KAM rules, of both instances
    custom_scores: str = ""
    macros: bool = False  # ADR-0033
    archives: bool = False  # ADR-0023
    archive_scan: bool = True  # their contents to ClamAV once more, unpacked
    archive_limits: archive.Limits = archive.Limits()

    @classmethod
    def load(cls, session: Session) -> CheckConfig:
        s = SettingsService(session)
        return cls(
            antivirus=s.get("checks.antivirus") == "on", spam=s.get("checks.spam") == "on",
            spam_max_bytes=s.get("spam.max_size_kb") * 1024,
            timeout=float(s.get("check.timeout_seconds")),
            spf=s.get("spf.check") == "on",
            spf_skip=tuple(items(s.get("mail.trusted_networks")))
            + tuple(items(s.get("dnsbl.skip_networks"))),
            mime_max_parts=s.get("mime.max_parts"), mime_max_depth=s.get("mime.max_depth"),
            dnsbl_sites=tuple(dnsbl.parse_sites(s.get("dnsbl.sites"))),
            dnsbl_mark=s.get("dnsbl.mark_threshold"),
            dnsbl_timeout=float(s.get("dnsbl.timeout_seconds")),
            dmarc=s.get("dmarc.check") == "on", dmarc_timeout=float(s.get("dmarc.timeout_seconds")),
            kam=s.get("kam.mode") != "off",
            # never the reason why the whole check runs out of time and the message has to wait
            kam_timeout=min(float(s.get("kam.timeout_seconds")), s.get("filter.time_limit_seconds") / 3),
            kam_scores=s.get("kam.scores"), custom_scores=s.get("spam.custom_scores"),
            macros=s.get("macros.check") == "on",
            archives=s.get("archive.check") == "on", archive_scan=s.get("archive.scan") == "on",
            archive_limits=archive.Limits(
                files=s.get("archive.max_files"), depth=s.get("archive.max_depth"),
                unpacked=s.get("archive.max_unpacked_mb") * archive.MB,
                seconds=min(float(s.get("archive.timeout_seconds")), s.get("filter.time_limit_seconds") / 3)),
        )


@dataclass
class Services:
    """The scanners, replaceable in tests."""

    clamav: object = None  # None: the real scanner (looked up at call time)
    spamassassin: object = None
    spamassassin_kam: object = None  # the KAM instance
    dns_resolve: object = None  # DNSBL lookups (name, timeout) -> A records
    dns_txt: object = None  # DMARC lookups (name, timeout) -> TXT records
    clamd: tuple | None = None  # for the contents of archives; with a fake ``clamav`` and no address: no scan


def run_checks(raw: bytes, direction: str, client_ip: str | None, cfg: CheckConfig,
               services: Services | None = None) -> list[Result]:
    """All verdicts. Raises ``scanners.CheckUnavailable`` when a switched-on check cannot answer."""
    sv = services or Services()
    from gw.mail.filter import add_headers  # filter imports this module

    clamav = sv.clamav or scanners.clamav
    spamassassin = sv.spamassassin or scanners.spamassassin
    # the message as it is delivered: a planted X-MKMG-* header must not change what the checks see
    shown = add_headers(raw, [])
    out = [scanners.mime(shown, cfg.mime_max_parts, cfg.mime_max_depth)]
    out.append(clamav(raw, cfg.timeout) if cfg.antivirus
               else Result("antivirus", "not_checked", detail="switched off"))
    out += _archives(shown, cfg, sv, out.pop())
    kam_result = (kam.ask(raw, cfg.kam_timeout, cfg.spam_max_bytes, sv.spamassassin_kam,
                          lambda: sa_rules.tables(sa_rules.scores_of(cfg.kam_scores),
                                                  sa_rules.scores_of(cfg.custom_scores)))
                  if cfg.kam and cfg.spam and len(raw) <= cfg.spam_max_bytes else None)
    # spam is scored both ways (outbound spam rule, PLAN.md §5.4)
    spam = (spamassassin(raw, cfg.timeout, cfg.spam_max_bytes) if cfg.spam
            else Result("spam", "not_checked", detail="switched off"))
    out.append(spam)
    if kam_result is not None:
        out.append(kam_result(spam))
    if direction != "in":
        out += [Result(s, "not_checked", detail="outbound") for s in ("dkim", "spf", "dmarc", "dnsbl")]
        return out
    out.append(scanners.dkim_from_tests(spam))
    if not cfg.spf:
        out.append(Result("spf", "not_checked", detail="switched off"))
    elif client_ip and in_networks(client_ip, cfg.spf_skip):
        out.append(Result("spf", "skipped", detail="internal or welcomed network"))
    else:
        out.append(scanners.spf_from_header(raw))
    out.append(_dmarc(raw, client_ip, cfg, sv, out[-1]))
    out.append(_dnsbl(client_ip, cfg, sv))
    return out


def _archives(raw: bytes, cfg: CheckConfig, sv: Services, antivirus: Result) -> list[Result]:
    """[antivirus, archive, macros]: a virus or something unreadable in an archive changes the antivirus
    verdict, macros never do."""
    if not cfg.archives and not cfg.macros:
        return [antivirus, *(Result(s, "not_checked", detail="switched off") for s in ("archive", "macros"))]
    scan = cfg.archive_scan and (sv.clamav is None or sv.clamd is not None)
    verdict, changed, macros = archive.examine(raw, cfg.archive_limits, antivirus if scan else None, sv.clamd,
                                               archives=cfg.archives, macros=cfg.macros)
    return [changed or antivirus, verdict, macros]


def archives_of(results: list[Result]) -> dict:
    """What the rules need to know about each archive and document."""
    return next((r.data for r in results if r.source == "archive" and r.data), {})


def _dmarc(raw: bytes, client_ip: str | None, cfg: CheckConfig, sv: Services,
           spf: Result) -> Result:
    if not cfg.dmarc:
        return Result("dmarc", "not_checked", detail="switched off")
    if not client_ip or in_networks(client_ip, cfg.spf_skip):
        return Result("dmarc", "skipped", detail="internal or welcomed network")
    checked = scanners.received_spf(raw) if cfg.spf else None  # None: SPF was not asked about this message
    return dmarc.evaluate(raw, spf.result if checked is not None else None, checked or "", cfg.dmarc_timeout,
                          sv.dns_txt)


def _dnsbl(client_ip: str | None, cfg: CheckConfig, sv: Services) -> Result:
    if not cfg.dnsbl_sites or cfg.dnsbl_mark <= 0:
        return Result("dnsbl", "not_checked", detail="switched off")
    if not client_ip or in_networks(client_ip, cfg.spf_skip):
        return Result("dnsbl", "skipped", detail="internal or welcomed network")
    return dnsbl.lookup(client_ip, list(cfg.dnsbl_sites), cfg.dnsbl_mark, cfg.dnsbl_timeout,
                        sv.dns_resolve or dnsbl.dns_resolve)


def hold_reason(results: list[Result]) -> str | None:
    by = {r.source: r for r in results}
    if by["antivirus"].result == "virus":
        return f"virus {by['antivirus'].detail}"
    if by["mime"].result == "broken":
        return "broken MIME"
    return None


def headers(results: list[Result], hold: str | None) -> list[tuple[str, str]]:
    by = {r.source: r for r in results}
    av = by["antivirus"]
    out = [("X-MKMG-Virus", av.detail if av.result == "virus" else av.result),
           ("X-MKMG-MIME", by["mime"].result)]
    if "archive" in by:
        out.append(("X-MKMG-Archive", by["archive"].result))
    if "macros" in by:
        out.append(("X-MKMG-Macros", by["macros"].result))
    spam = by.get("spam")
    if spam is not None and spam.result == "scored":
        out.append(("X-MKMG-Spam-Score", f"{spam.score:.1f}"))
        out.append(("X-MKMG-Spam-Tests", (spam.detail or "")[:900]))
    extra = by.get("kam")
    if extra is not None:
        out.append(("X-MKMG-KAM", extra.result if extra.score is None
                    else f"{extra.score:.1f} {(extra.detail or '')[:900]}".strip()))
    for src in ("spf", "dkim", "dmarc"):
        if src in by:
            out.append((f"X-MKMG-{src.upper()}", by[src].result))
    bl = by.get("dnsbl")
    if bl is not None:
        out.append(("X-MKMG-DNSBL", bl.result if bl.score is None
                    else f"{bl.result} {bl.score:g} {bl.detail or ''}".strip()))
    model = by.get("model")
    if model is not None:  # shadow only (ADR-0015): an opinion in the header, never a decision
        out.append(("X-MKMG-Model", model.result if model.score is None
                    else f"{model.result} {model.score:.3f} shadow"))
    if hold:
        out.append(("X-MKMG-Hold", hold))
    return out


def store(session: Session, gw_id: str, results: list[Result]) -> None:
    """Replace the verdicts of this message (a retry recomputes them)."""
    session.execute(delete(Verdict).where(Verdict.gw_id == gw_id))
    session.add_all(Verdict(gw_id=gw_id, source=r.source, result=r.result, score=r.score,
                            detail=(r.detail or "").replace("\0", "?")[:2000] or None) for r in results)
    session.commit()
