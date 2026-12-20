"""Known open DNS lists for postscreen (Mail Proxy → DNSBL): a catalogue to add from, nothing on by default.

Each entry was answered by its test point (127.0.0.2) from the lab resolver on 20.12.2026; closed lists
(SORBS, manitu, blocklist.de) are left out. Return codes keep a list's error answers (e.g. Spamhaus
127.255.255.x for queries through public resolvers) from counting as a listing. Negative weight: an allowlist.
"""

from __future__ import annotations

from dataclasses import dataclass

from gw.i18n import N_


@dataclass(frozen=True)
class Known:
    zone: str
    codes: str
    weight: int
    note: str  # msgid


CATALOG = (
    Known("zen.spamhaus.org", "127.0.0.[2..11]", 3,
          N_("Spamhaus ZEN (SBL, XBL, PBL). Free only for small volume and never through public DNS "
             "resolvers (the gateway has its own); larger or commercial use needs a Spamhaus DQS key.")),
    Known("b.barracudacentral.org", "127.0.0.2", 2,
          N_("Barracuda Reputation Block List. Free; register the address of the gateway's resolver at "
             "barracudacentral.org first, otherwise it answers nothing.")),
    Known("bl.spamcop.net", "127.0.0.2", 2,
          N_("SpamCop: sources of reported spam; entries expire by themselves.")),
    Known("bl.mailspike.net", "127.0.0.2", 2, N_("Mailspike blocklist.")),
    Known("psbl.surriel.com", "127.0.0.2", 1, N_("Passive Spam Block List: addresses that hit spam traps.")),
    Known("truncate.gbudb.net", "127.0.0.2", 1, N_("GBUdb Truncate: addresses with a very bad record.")),
    Known("bl.0spam.org", "127.0.0.2", 1, N_("0spam blocklist.")),
    Known("dnsbl-1.uceprotect.net", "127.0.0.2", 1,
          N_("UCEPROTECT level 1 (single addresses). Lists aggressively: keep its weight low.")),
    Known("list.dnswl.org", "127.0.[0..255].[2..3]", -2,
          N_("DNSWL allowlist: known good mail servers (medium and high trust) lower the score. "
             "Free for small volume.")),
    Known("wl.mailspike.net", "127.0.0.[18..20]", -2,
          N_("Mailspike allowlist: servers with a good reputation lower the score.")),
)


def missing(current_zones: set[str]) -> list[Known]:
    """Catalogue entries not in the table yet (by zone)."""
    return [k for k in CATALOG if k.zone not in current_zones]
