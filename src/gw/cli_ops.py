"""CLI of stage 8 (ADR-0016): ``mkmg backup run|check``, ``mkmg metrics``, ``mkmg doctor``;
``mkmg rejects collect`` (ADR-0020)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from gw import config


def _setting_as_service_user(key: str):
    """Root has no database login (peer auth): ask the CLI as the service user."""
    from gw.cli_mail import SERVICE_USER

    mkmg = str(Path(sys.executable).with_name("mkmg"))
    done = subprocess.run(
        ["runuser", "-u", SERVICE_USER, "--", mkmg, "settings", "get", key],
        capture_output=True,
        cwd="/",
        check=False,
        timeout=60,
    )
    if done.returncode != 0:
        raise RuntimeError(f"cannot read setting {key}: {done.stderr.decode(errors='replace')[:200]}")
    return json.loads(done.stdout)


def _mail_result(result: str, text: str) -> None:
    """Tell the administrator (ADR-0027). Whatever goes wrong here, the backup keeps its own result."""
    from gw.cli_mail import SERVICE_USER

    mkmg = str(Path(sys.executable).with_name("mkmg"))
    try:
        done = subprocess.run(
            ["runuser", "-u", SERVICE_USER, "--", mkmg, "report", "backup", "--result", result],
            input=text.encode("utf-8", "replace"), capture_output=True, cwd="/", check=False, timeout=180)
        print((done.stdout + done.stderr).decode(errors="replace").strip()[-500:])
    except (OSError, subprocess.SubprocessError) as exc:
        print(f"mail about the backup: NOT sent: {type(exc).__name__}", file=sys.stderr)


def cmd_backup_run(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import backup
    from gw.cli_mail import _is_root

    if not _is_root():
        print("mkmg backup run: run as root", file=sys.stderr)
        return 2
    try:
        root = Path(args.dir or _setting_as_service_user("backup.dir"))
        keep = args.keep_days or int(_setting_as_service_user("backup.keep_days"))
        res = backup.run_backup(root, keep)
    except Exception as exc:  # noqa: BLE001 — reported, the timer unit turns failed
        print(f"backup FAILED: {exc}", file=sys.stderr)
        _mail_result("error", str(exc))
        return 1
    sizes = ", ".join(f"{n} {m['bytes']} B ({m.get('entries', '-')} files)" for n, m in res.files.items())
    line = f"backup OK: {res.path} — {sizes}; checked; removed old: {len(res.removed)}"
    print(line)
    _mail_result("ok", line)
    return 0


def cmd_backup_check(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import backup

    try:
        backup.check(Path(args.path))
    except Exception as exc:  # noqa: BLE001
        print(f"backup check FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"backup check OK: {args.path}")
    return 0


def cmd_metrics(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import metrics
    from gw.db import make_engine, make_session_factory
    from gw.settings import SettingsService

    with make_session_factory(make_engine(cfg.database_url))() as s:
        text = metrics.collect(s, SettingsService(s).get("queue.alert_deferred"))
    if args.write:
        metrics.write(text, Path(args.path) if args.path else metrics.DEFAULT_PATH)
    else:
        print(text, end="")
    return 0


def cmd_rejects_collect(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    import subprocess

    from gw.db import make_engine, make_session_factory
    from gw.mail import rejects
    from gw.settings import SettingsService

    with make_session_factory(make_engine(cfg.database_url))() as s:
        rep = rejects.collect(s, subprocess.run, SettingsService(s).get("tracking.reject_days"))
    print(f"rejects: added {rep.added}, not understood {rep.skipped}, deleted as expired {rep.purged}")
    return 0


def cmd_doctor(_cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw import doctor

    problems = doctor.check()
    for p in problems:
        print(f"PROBLEM {p}")
    print("secrets: OK" if not problems else f"secrets: {len(problems)} problem(s)")
    return 1 if problems else 0


def add_parsers(sub) -> None:
    bk = sub.add_parser("backup", help="backup of the database, gateway data and keys (ADR-0016)")
    bs = bk.add_subparsers(dest="b_cmd", required=True)
    r = bs.add_parser("run", help="write and check a new backup, then delete the expired ones (root)")
    r.add_argument("--dir", help="default: setting backup.dir")
    r.add_argument("--keep-days", type=int, help="default: setting backup.keep_days")
    r.set_defaults(func=cmd_backup_run)
    c = bs.add_parser("check", help="check a backup folder")
    c.add_argument("path")
    c.set_defaults(func=cmd_backup_check)
    m = sub.add_parser("metrics", help="queue metrics, Prometheus text")
    m.add_argument("--write", action="store_true", help="write the textfile for node_exporter")
    m.add_argument("--path")
    m.set_defaults(func=cmd_metrics)
    rj = sub.add_parser("rejects", help="refusals on receipt for the Tracking Center (ADR-0020)")
    rjs = rj.add_subparsers(dest="rj_cmd", required=True)
    rjs.add_parser("collect", help="read new refusals from the Postfix journal").set_defaults(
        func=cmd_rejects_collect)
    sub.add_parser("doctor", help="check owners and modes of secret files").set_defaults(func=cmd_doctor)
