"""A synthetic backup of the other gateway, laid out as the backup and the rule database write it."""

from __future__ import annotations

import io
import tarfile

DOMAINS = "#Head office\nexample.local 1\nbranch.example.local 1\n"
CONF = """section: mail
\tbanner Example gateway
\tdnsbl_sites bl.example.org*2,dnsbl.example.net=127.0.0.2
\tdnsbl_threshold 2
\tgreylist 0
\tmaxsize 20971521
\trelay 10.0.0.5
\trelaynomx 1
\trelayport 2525
\tspf 0

section: spamquar
\tlifetime 21

section: admin
\tdkim_sign 1
\tdkim_selector claude
\temail admin@example.local

section: clamav
\tarchivemaxrec 7
"""
LDAP = """ldap: office
\tmode ldaps
\tserver1 10.0.0.7
\tbasedn DC=example,DC=local
\tbinddn CN=reader,DC=example,DC=local
\tbindpw Y2xhdWRlLXNlY3JldA==
\tfilter (objectClass=user)

ldap: second
\tserver1 10.0.0.8
"""
FILES = {
    "etc/pmg/pmg.conf": CONF,
    "etc/pmg/domains": DOMAINS,
    "etc/pmg/mynetworks": "10.1.0.0/16 #Branch\n10.2.0.0/16 #\n",
    "etc/pmg/transport": "#Partner\npartner.example.net smtp:[10.0.0.9]:25\nmx.example.net smtp:mail.example.net:25\n"
                         "lmtp.example.net lmtp:inet:10.0.0.3:24\n",
    "etc/pmg/tls_policy": "example.org encrypt\n",
    "etc/pmg/ldap.conf": LDAP,
    "etc/mail/spamassassin/pmg-scores.cf": "# too strict\nscore CLAUDE_RULE 1.500\n",
    "etc/pmg/pmg-api.key": "claude-private-key",
    "etc/shadow": "claude-shadow",
}


def cell(value) -> str:
    if value is None:
        return r"\N"
    out = str(value)
    for a, b in (("\\", r"\\"), ("\t", r"\t"), ("\n", r"\n"), ("\r", r"\r")):
        out = out.replace(a, b)
    return out


def bytea(value: str) -> str:
    return "\\x" + value.encode().hex()


class Ruledb:
    """Objects and rules by name, as the panel of the other gateway would create them."""

    def __init__(self) -> None:
        self.groups: list[tuple] = []
        self.objects: list[tuple] = []
        self.attributes: list[tuple] = []
        self.group_attributes: list[tuple] = []
        self.rules: list[tuple] = []
        self.rule_attributes: list[tuple] = []
        self.links: list[tuple] = []
        self.prefs: list[tuple] = []

    def group(self, name: str, kind: str, *objects, all_: bool = False, invert: bool = False) -> int:
        """``objects``: (type, value) or (type, value, {attribute: value})."""
        gid = len(self.groups) + 1
        self.groups.append((gid, name, "", kind))
        for otype, value, *attrs in objects:
            oid = len(self.objects) + 1
            self.objects.append((oid, otype, gid, bytea(value)))
            self.attributes += [(oid, k, bytea(v)) for k, v in (attrs[0] if attrs else {}).items()]
        self.group_attributes += [(gid, k, bytea("1")) for k, on in (("and", all_), ("invert", invert)) if on]
        return gid

    def rule(self, name: str, priority: int, active: int = 1, direction: int = 0, attrs=(), **blocks) -> int:
        """``blocks``: from_ / to / when / what / action = group ids."""
        rid = 100 + len(self.rules)
        self.rules.append((rid, name, priority, active, direction))
        for n, block in enumerate(("from_", "to", "when", "what", "action")):
            self.links += [(gid, rid, n) for gid in blocks.get(block, ())]
        self.rule_attributes += [(rid, k, bytea("1")) for k in attrs]
        return rid

    def sql(self) -> bytes:
        tables = (
            ("attribut", "object_id, name, value", self.attributes),
            ("object", "id, objecttype, objectgroup_id, value", self.objects),
            ("objectgroup", "id, name, info, class", self.groups),
            ("objectgroup_attributes", "objectgroup_id, name, value", self.group_attributes),
            ("rule", "id, name, priority, active, direction", self.rules),
            ("rule_attributes", "rule_id, name, value", self.rule_attributes),
            ("rulegroup", "objectgroup_id, rule_id, grouptype", self.links),
            ("userprefs", "pmail, name, data, mtime", self.prefs),
        )
        out = ["SET client_encoding = 'SQL_ASCII';", "DROP TABLE claude_never_run;"]
        for name, columns, rows in tables:
            out += [f"COPY {name} ({columns}) FROM stdin;", *("\t".join(map(cell, r)) for r in rows), "\\.", ""]
        return "\n".join(out).encode()


def tar(files: dict[str, bytes], mode: str = "w") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode=mode) as t:
        for name, data in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def make(db: Ruledb, files: dict[str, str] | None = None, prefix: str = "./", **extra: bytes) -> bytes:
    config = tar({k: v.encode() for k, v in (FILES if files is None else files).items()})
    members = {
        "config_backup.tar": config, "Proxmox_ruledb.sql": db.sql(),
        "version.txt": b"product: pmg-api\nversion: 8.2.0/abc\nbackuptime:1766400000:\n",
        "proxmox_backup_v1.md5": b"", **extra,
    }
    return tar({prefix + k: v for k, v in members.items()}, "w:gz")


def office() -> Ruledb:
    """A small set in the way of the stock rules of the other gateway."""
    db = Ruledb()
    accept = db.group("Accept", "action", (4000, ""))
    block = db.group("Block", "action", (4001, ""))
    quarantine = db.group("Quarantine", "action", (4006, ""))
    tag = db.group("Modify Spam Subject", "action", (4003, "subject:SPAM: __SUBJECT__"))
    notify = db.group("Notify Admin", "action", (4002, "__ADMIN__", {"subject": "x", "body": "y", "attach": "N"}))
    blacklist = db.group("Blacklist", "who", (1001, "nomail@example.org"), (1000, r".*@spam\.example\.org"))
    trusted = db.group("Partners", "who", (1002, "partner.example.net"), (1004, "10.3.0.0/16"))
    virus = db.group("Virus", "what", (3001, ""))
    spam = db.group("Spam (Level 5)", "what", (3000, "5"))
    exe = db.group("Dangerous Content", "what", (3004, r".*\.(exe|scr)"), (3003, "content-type:application/x-ms-dos"))
    hours = db.group("Office Hours", "when", (2000, "480-960"))
    db.group("Unused", "who", (1002, "unused.example.org"))
    db.group("GreyExclusion", "greylist", (1004, "10.4.0.0/16"), (1002, "grey.example.org"))
    db.rule("Blacklist", 98, from_=[blacklist], action=[block])
    db.rule("Block Viruses", 96, what=[virus], action=[quarantine, notify])
    db.rule("Block Dangerous Files", 93, active=0, what=[exe], action=[block])
    db.rule("Quarantine Spam", 80, from_=[trusted], what=[spam], attrs=["from-invert"], action=[tag, quarantine])
    db.rule("Outgoing", 60, direction=1, when=[hours], to=[trusted], action=[accept])
    db.prefs = [("user@example.local", "WL", "friend@example.org,*@example.net", 1),
                ("user@example.local", "BL", "bad*@example.org,worse.example.org", 1)]
    return db
