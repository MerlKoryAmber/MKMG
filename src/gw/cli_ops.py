"""``mkmg backup run|check|index|restore|db`` (ADR-0038); of ADR-0016 ``mkmg metrics``, ``mkmg doctor``;
``mkmg rejects collect`` (ADR-0020)."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from gw import config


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


def _backups(cfg: config.BootstrapConfig):
    from gw.backup_root import Backups
    from gw.cli_mail import _is_root

    if not _is_root():
        print("mkmg backup: run as root", file=sys.stderr)
        return None
    return Backups(cfg.data_dir, ad_secret=cfg.ad_secret_file)


def cmd_backup_run(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    b = _backups(cfg)
    if b is None:
        return 2
    try:
        if args.scheduled and not b.due():
            print("backup: not due")
            return 0
        if args.dir:
            b.root = Path(args.dir)
        keep = args.keep_days
        if keep is None and args.scheduled:  # one made by hand deletes nothing
            keep = int(b.service.setting("backup.keep_days"))
        path, removed = b.make(keep)
        if not args.dir:
            b.index()
    except Exception as exc:  # noqa: BLE001 — reported, the timer unit turns failed
        print(f"backup FAILED: {exc}", file=sys.stderr)
        _mail_result("error", str(exc))
        return 1
    line = f"backup OK: {path} — {path.stat().st_size} B; checked; removed old: {len(removed)}"
    print(line)
    _mail_result("ok", line)
    return 0


def cmd_backup_check(_cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw import backup

    path = Path(args.path)
    try:
        b = backup.unpack(backup.load(path.parent, path.name))
    except (OSError, backup.BackupError) as exc:
        print(f"backup check FAILED: {exc}", file=sys.stderr)
        return 1
    print(f"backup check OK: {path}: version {b.version}, made {b.created_at}, {len(b.files)} key files")
    return 0


def cmd_backup_index(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    b = _backups(cfg)
    if b is None:
        return 2
    print(f"backups: {b.index()}")
    return 0


def cmd_backup_restore(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    """The way back when the console cannot be reached; the console does the same."""
    from gw.backup import BackupError
    from gw.backup_root import ApplyFailed

    b = _backups(cfg)
    if b is None:
        return 2
    try:
        if not args.apply:
            print(json.dumps(b.show(args.name), ensure_ascii=False, indent=1))
            print("nothing changed; add --apply to restore", file=sys.stderr)
            return 0
        print(b.restore(args.name, sorted(set(args.part), reverse=True), "cli:root"))
    except ApplyFailed as exc:
        print(f"restored, but the services did not take it: {exc}", file=sys.stderr)
        return 4
    except (BackupError, OSError, RuntimeError, subprocess.SubprocessError) as exc:
        text = str(exc)
        if text.startswith("{"):
            text = json.loads(text)["text"]
        print(f"restore FAILED: {text}", file=sys.stderr)
        return 1
    return 0


def cmd_backup_db(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    """(service user) The database part: export to stdout, or compare / restore from stdin. Exit 3: refused,
    the text is for the console."""
    from gw import backup_db
    from gw.db import make_engine, make_session_factory

    with make_session_factory(make_engine(cfg.database_url))() as s:
        if args.what == "export":
            json.dump(backup_db.export(s), sys.stdout, ensure_ascii=False)
            return 0
        try:
            done = backup_db.restore(s, json.load(sys.stdin), args.part, args.actor, args.name,
                                     write=args.what == "restore")
        except ValueError as exc:  # a rule, a setting or the backup itself; nothing was written
            text = str(exc)
            if getattr(exc, "ui", None):  # a text with parameters: the console fills it in in its language
                params = {k: v if isinstance(v, (int, float, list, tuple)) else str(v)[:200]
                          for k, v in getattr(exc, "params", {}).items()}
                text = json.dumps({"ui": exc.ui, "params": params, "setting": getattr(exc, "setting", ""),
                                   "text": text[:500]})
            print(text, file=sys.stderr)
            return 3
    json.dump(done, sys.stdout, ensure_ascii=False)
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
    bk = sub.add_parser("backup", help="backups of the settings and rules (ADR-0038)")
    bs = bk.add_subparsers(dest="b_cmd", required=True)
    r = bs.add_parser("run", help="write and check a new backup, then delete the expired ones (root)")
    r.add_argument("--dir", help="default: setting backup.dir")
    r.add_argument("--keep-days", type=int, help="also delete older ones (--scheduled: as in the settings)")
    r.add_argument("--scheduled", action="store_true", help="(hourly timer) only when it is due")
    r.set_defaults(func=cmd_backup_run)
    ix = bs.add_parser("index", help="(root) refresh the list the console shows")
    ix.set_defaults(func=cmd_backup_index)
    x = bs.add_parser("restore", help="(root) show what a restore would change; --apply restores")
    x.add_argument("name", help="file name in the backup folder")
    x.add_argument("--part", nargs="+", choices=("rules", "config"), default=["rules"])
    x.add_argument("--apply", action="store_true")
    x.set_defaults(func=cmd_backup_restore)
    d = bs.add_parser("db", help="(service user) the database part of a backup")
    d.add_argument("what", choices=("export", "compare", "restore"))
    d.add_argument("--part", nargs="+", choices=("rules", "config"), default=[])
    d.add_argument("--actor", default="cli")
    d.add_argument("--name", default="")
    d.set_defaults(func=cmd_backup_db)
    c = bs.add_parser("check", help="check a backup file")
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
