"""Left menu: the navigation tree of the other gateway (owner 20.12.2026, ADR-0013 п. 1).

A parent node is a page itself. Labels are English msgids.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Node:
    path: str
    label: str
    perm: str
    children: tuple[Node, ...] = field(default=())


TREE: tuple[Node, ...] = (
    Node("/dashboard", "Dashboard", "dashboard"),
    Node(
        "/rules",
        "Mail Filter",
        "view_rules",
        (
            Node("/objects/action", "Action Objects", "view_rules"),
            Node("/objects/who", "Who Objects", "view_rules"),
            Node("/objects/what", "What Objects", "view_rules"),
            Node("/objects/when", "When Objects", "view_rules"),
        ),
    ),
    Node(
        "/config",
        "Configuration",
        "view_config",
        (
            Node("/config/mailproxy", "Mail Proxy", "view_config"),
            Node("/config/spam", "Spam Detector", "view_config"),
            Node("/config/virus", "Virus Detector", "view_config"),
            Node("/config/users", "User Management", "view_config"),
            Node("/config/certificates", "Certificates", "view_config"),
            Node("/config/import", "Import from another gateway", "edit_config"),
        ),
    ),
    Node(
        "/admin",
        "Administration",
        "view_server",
        (
            Node("/quarantines/spam", "Spam Quarantine", "view_quarantine"),
            Node("/quarantines/virus", "Virus Quarantine", "view_quarantine"),
            Node("/quarantines/attachment", "Attachment Quarantine", "view_quarantine"),
            Node("/userlists/welcome", "User Welcomelist", "view_userlists"),
            Node("/userlists/block", "User Blocklist", "view_userlists"),
            Node("/tracking", "Tracking Center", "view_tracking"),
            Node("/queues", "Queues", "view_queue"),
            Node("/audit", "Audit Log", "view_audit"),
        ),
    ),
    Node(
        "/stats",
        "Statistics",
        "view_stats",
        (
            Node("/stats/spamscores", "Spam Scores", "view_stats"),
            Node("/stats/virus", "Virus Charts", "view_stats"),
            Node("/stats/hourly", "Hourly Distribution", "view_stats"),
            Node("/stats/domain", "Domain", "view_stats"),
            Node("/stats/sender", "Sender", "view_stats"),
            Node("/stats/receiver", "Receiver", "view_stats"),
            Node("/stats/rejects", "Refusals", "view_stats"),
        ),
    ),
)


def visible(can) -> list[tuple[Node, list[Node], bool]]:
    """(node, visible children, node itself openable) for a principal's ``can``. A parent the role cannot
    open is still shown when one of its children is open to it (as a heading)."""
    out = []
    for n in TREE:
        kids = [c for c in n.children if can(c.perm)]
        if can(n.perm) or kids:
            out.append((n, kids, can(n.perm)))
    return out


def find(path: str) -> tuple[Node | None, Node | None]:
    """(top node, child) for a path; the longest matching prefix wins."""
    best: tuple[Node | None, Node | None] = (None, None)
    best_len = -1
    for n in TREE:
        for cand, pair in [(n, (n, None))] + [(c, (n, c)) for c in n.children]:
            if (path == cand.path or path.startswith(cand.path + "/")) and len(cand.path) > best_len:
                best, best_len = pair, len(cand.path)
    return best


def first_page(can) -> str:
    for n, kids, own in visible(can):
        if own:
            return n.path
        if kids:
            return kids[0].path
    return "/login"
