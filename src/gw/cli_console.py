"""Console commands (stage 5, ADR-0013).

mkmg users list
mkmg users add NAME --role admin|qmanager|audit|helpdesk [--password-stdin] [--comment TEXT]
mkmg users passwd NAME [--password-stdin]
mkmg users set NAME [--role R] [--enable | --disable] [--no-second-factor]
mkmg users delete NAME
mkmg console                    run the HTTPS console (service mkmg-console)
mkmg root run-requests          (root, service mkmg-root) carry out the console's root requests
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import os
import re
import sys
import tempfile
from pathlib import Path

from gw import config, rootreq

TLS_DIR = "tls"
MAX_PEM = 64 * 1024  # the console refuses bigger uploads too
UPLOAD_DIR = "tls-upload"


def _session(cfg: config.BootstrapConfig):
    from gw.db import make_engine, make_session_factory

    return make_session_factory(make_engine(cfg.database_url))()


def _password(args: argparse.Namespace) -> str:
    if args.password_stdin or not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\r\n")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Again: "):
        raise ValueError("the passwords differ")
    return first


def _actor(args: argparse.Namespace) -> str:
    return getattr(args, "actor", None) or f"cli:{getpass.getuser()}"


def cmd_users_list(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from sqlalchemy import select

    from gw.db.models_console import ConsoleUser

    with _session(cfg) as session:
        for u in session.scalars(select(ConsoleUser).order_by(ConsoleUser.name)):
            state = "enabled" if u.enabled else "disabled"
            second = "\tsecond factor" if u.second_factor else ""
            print(f"{u.name}\t{u.role}\t{state}\t{u.comment}{second}")
    return 0


def cmd_users_add(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.web import auth

    with _session(cfg) as session:
        auth.add_user(session, args.name, args.role, _password(args), _actor(args), args.comment or "")
    print(f"user {args.name.lower()} added ({args.role})")
    return 0


def cmd_users_passwd(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.web import auth

    with _session(cfg) as session:
        auth.update_user(session, args.name, _actor(args), password=_password(args))
    print(f"password of {args.name.lower()} changed")
    return 0


def cmd_users_set(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.web import auth

    enabled = True if args.enable else False if args.disable else None
    with _session(cfg) as session:
        u = auth.update_user(session, args.name, _actor(args), role=args.role, enabled=enabled,
                             second_factor=False if args.no_second_factor else None)
        print(f"{u.name}\t{u.role}\t{'enabled' if u.enabled else 'disabled'}")
    return 0


def cmd_users_delete(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.web import auth

    with _session(cfg) as session:
        auth.delete_user(session, args.name, _actor(args))
    print(f"user {args.name.lower()} deleted")
    return 0


STOP_SECONDS = 3


def cmd_console(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    import uvicorn

    from gw.db import make_engine
    from gw.quarantine.store import Vault
    from gw.web.app import create_app

    tls = Path(cfg.data_dir) / TLS_DIR
    app = create_app(
        make_engine(cfg.database_url),
        vault=lambda: Vault.from_files(cfg.data_dir, cfg.mail_key_file),
        console=True,
        data_dir=cfg.data_dir,
        secure_cookies=True,
        dev_passwordless=cfg.dev_passwordless,
        mfa_secret_file=cfg.mfa_secret_file,
        console_port=cfg.console_port,
    )
    uvicorn.run(
        app,
        host=cfg.console_host,
        port=cfg.console_port,
        log_level="info",
        access_log=False,
        ssl_certfile=str(tls / "console.crt"),
        ssl_keyfile=str(tls / "console.key"),
        proxy_headers=False,
        server_header=False,
        # an open page of a browser keeps its connection: without a limit a restart waits for it until systemd
        # kills the process, and a move to another port looks like a dead console
        timeout_graceful_shutdown=STOP_SECONDS,
    )
    return 0


# --- root side ---------------------------------------------------------------------------------------------
def _write_secret(path: str, text: str) -> None:
    import grp

    target = Path(path)
    fd, tmp = tempfile.mkstemp(dir=target.parent, prefix=f".{target.name}.")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
        os.chown(tmp, 0, grp.getgrnam("mkmg").gr_gid)
        os.chmod(tmp, 0o640)
        os.replace(tmp, target)
    except BaseException:  # a full disk: no copy of the secret stays behind
        Path(tmp).unlink(missing_ok=True)
        raise


def install_certificate(data_dir: str, name: str) -> tuple[int, str]:
    """Check an uploaded certificate and key (they must match) and make them the console's."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import load_pem_private_key

    if not re.fullmatch(r"[0-9a-f]{16}", name):
        return 1, "bad upload name"
    try:
        with rootreq.SafeDir(Path(data_dir) / UPLOAD_DIR) as up:
            try:
                cert_pem, key_pem = up.read(f"{name}.crt", MAX_PEM), up.read(f"{name}.key", MAX_PEM)
            finally:
                up.unlink(f"{name}.crt")
                up.unlink(f"{name}.key")
        cert = x509.load_pem_x509_certificate(cert_pem)
        private = load_pem_private_key(key_pem, password=None)
        if cert.public_key().public_numbers() != private.public_key().public_numbers():
            return 1, "the key does not belong to the certificate"
    except (OSError, ValueError, TypeError, rootreq.RequestError):
        # no exception text: it could quote bytes of a file the service user cannot read
        return 1, "not a PEM certificate and an unencrypted key of a sane size"
    with rootreq.SafeDir(Path(data_dir) / TLS_DIR) as tls:
        for suffix, data in (("crt", cert_pem), ("key", key_pem)):
            tls.write(f"console.{suffix}", data, 0o600, owner=tls.stat)
    import subprocess

    done = subprocess.run(
        ["/usr/bin/systemctl", "restart", "mkmg-console"], capture_output=True, text=True, check=False
    )
    return done.returncode, f"installed: {cert.subject.rfc4514_string()}\n{done.stderr}"


def dkim_keygen(selector: str, bits: int) -> tuple[int, str]:
    """Root: create /etc/mkmg/dkim/<selector>.key (root:mkmg 640) unless it exists; the DNS record back."""
    import shutil

    from gw.mail import dkim_sign

    try:
        record = dkim_sign.generate(selector, bits)
        for path, mode in ((dkim_sign.DKIM_DIR, 0o750), (dkim_sign.DKIM_DIR / f"{selector}.key", 0o640)):
            shutil.chown(path, user="root", group="mkmg")
            os.chmod(path, mode)
    except (OSError, LookupError, dkim_sign.DkimError) as exc:
        return 1, f"key not created: {exc}"
    return 0, f"{selector}._domainkey TXT {record}"


def dkim_import(selector: str, pem: str) -> tuple[int, str]:
    """Root: keep a key brought from another gateway; it takes the place of ours under the same selector."""
    import shutil

    from gw.mail import dkim_sign

    try:
        key, bits = dkim_sign.imported(pem.encode("ascii"))
        dkim_sign.DKIM_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)
        shutil.chown(dkim_sign.DKIM_DIR, user="root", group="mkmg")
        os.chmod(dkim_sign.DKIM_DIR, 0o750)
        _write_secret(str(dkim_sign.DKIM_DIR / f"{selector}.key"), key.rstrip("\n"))
    except (OSError, LookupError, ValueError) as exc:
        return 1, f"key not written: {exc}"
    return 0, f"RSA {bits}\n{selector}._domainkey TXT {dkim_sign.dns_record(key.encode('ascii'))}"


def cmd_dkim_keygen(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import cli_mail

    if not cli_mail._is_root():
        print("error: run as root", file=sys.stderr)
        return 2
    rc, text = dkim_keygen(args.selector, args.bits)
    print(text, file=sys.stderr if rc else sys.stdout)
    return rc


def cmd_dkim_show(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.mail import dkim_sign

    try:
        record = dkim_sign.dns_record((dkim_sign.DKIM_DIR / f"{args.selector}.key").read_bytes())
    except (OSError, ValueError) as exc:
        print(f"no readable key for selector {args.selector}: {exc}", file=sys.stderr)
        return 1
    print(f"{args.selector}._domainkey TXT {record}")
    return 0


def cmd_root_run(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import backup_root, cli_mail, cli_net, netapply

    if not cli_mail._is_root():
        print("error: run as root (service mkmg-root)", file=sys.stderr)
        return 2
    mkmg = str(Path(sys.executable).with_name("mkmg"))

    def secret(args):
        _write_secret(cfg.ad_secret_file, args["password"])
        return 0, "AD bind password stored"

    def mfa_secret(args):
        _write_secret(cfg.mfa_secret_file, args["secret"])
        return 0, "secret of MK 2FA stored"

    special = {"ad-secret": secret, "mfa-secret": mfa_secret,
               "certificate": lambda a: install_certificate(cfg.data_dir, a["name"]),
               "dkim-keygen": lambda a: dkim_keygen(a["selector"], a["bits"]),
               "dkim-import": lambda a: dkim_import(a["selector"], a["pem"]),
               **cli_net.handlers(cfg.data_dir),
               **backup_root.handlers(
                   lambda: backup_root.Backups(cfg.data_dir, ad_secret=cfg.ad_secret_file))}
    if (netapply.netconf.NET_DIR / netapply.UNAUDITED).exists():  # a return at boot, its line still owed
        with contextlib.suppress(Exception):
            cli_net.net().audit_boot()
    n = rootreq.run_all(cfg.data_dir, mkmg, special=special, net=args.net)
    print(f"requests processed: {n}")
    return 0


def add_parsers(sub) -> None:
    from gw.web.auth import ROLES

    us = sub.add_parser("users", help="console accounts").add_subparsers(dest="u_cmd", required=True)
    us.add_parser("list", help="all accounts").set_defaults(func=cmd_users_list)
    a = us.add_parser("add", help="new account (password from the terminal or stdin)")
    a.add_argument("name")
    a.add_argument("--role", choices=ROLES, required=True)
    a.add_argument("--comment")
    a.add_argument("--password-stdin", action="store_true")
    a.add_argument("--actor")
    a.set_defaults(func=cmd_users_add)
    pw = us.add_parser("passwd", help="change a password (also unlocks)")
    pw.add_argument("name")
    pw.add_argument("--password-stdin", action="store_true")
    pw.add_argument("--actor")
    pw.set_defaults(func=cmd_users_passwd)
    s = us.add_parser("set", help="role, enable or disable")
    s.add_argument("name")
    s.add_argument("--role", choices=ROLES)
    s.add_argument("--no-second-factor", action="store_true",
                   help="sign in by the password alone, for example when MK 2FA does not answer (ADR-0047)")
    g = s.add_mutually_exclusive_group()
    g.add_argument("--enable", action="store_true")
    g.add_argument("--disable", action="store_true")
    s.add_argument("--actor")
    s.set_defaults(func=cmd_users_set)
    d = us.add_parser("delete", help="remove an account")
    d.add_argument("name")
    d.add_argument("--actor")
    d.set_defaults(func=cmd_users_delete)
    sub.add_parser("console", help="run the HTTPS console").set_defaults(func=cmd_console)
    dk = sub.add_parser("dkim", help="DKIM signing key (ADR-0014)")
    dk = dk.add_subparsers(dest="d_cmd", required=True)
    kg = dk.add_parser("keygen", help="(root) create the key for a selector unless it exists")
    kg.add_argument("--selector", default="mkmg")
    kg.add_argument("--bits", type=int, choices=(1024, 2048, 4096), default=2048)
    kg.set_defaults(func=cmd_dkim_keygen)
    sh = dk.add_parser("show", help="the DNS TXT record of a selector's key")
    sh.add_argument("--selector", default="mkmg")
    sh.set_defaults(func=cmd_dkim_show)
    ro = sub.add_parser("root", help="(service mkmg-root) console requests that need root")
    rr = ro.add_subparsers(dest="r_cmd", required=True).add_parser("run-requests")
    rr.add_argument("--net", action="store_true", help="(service mkmg-net) the queue of the network")
    rr.set_defaults(func=cmd_root_run)
