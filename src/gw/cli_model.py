"""CLI of the model (ADR-0015, ADR-0018): ``mkmg labels``, ``mkmg model``, ``mkmg learn`` (port pipe).

Everything here also has a place in the web (Spam Detector → Model); the root helper runs these for it."""

from __future__ import annotations

import argparse
import contextlib
import os
from pathlib import Path

from gw import config
from gw.settings.model_defs import _abs_path


def _session(cfg: config.BootstrapConfig):
    from gw.db import make_engine, make_session_factory

    return make_session_factory(make_engine(cfg.database_url))()


def cmd_labels_collect(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.model import labels

    with _session(cfg) as s:
        c = labels.collect(s)
    print(f"labels added {c.added}, changed {c.changed}, "
          f"skipped {c.skipped} (message or its verdicts already purged)")
    return 0


def cmd_labels_stats(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from sqlalchemy import func, select

    from gw.db.models_model import Label

    with _session(cfg) as s:
        rows = dict(s.execute(select(Label.label, func.count()).group_by(Label.label)).all())
    print(f"spam {rows.get('spam', 0)}, ham {rows.get('ham', 0)}")
    return 0


def cmd_model_train(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.model import labels, logistic
    from gw.settings import SettingsService

    with _session(cfg) as s:
        labels.collect(s)
        rows = labels.rows_by_time(s)
        from gw.model import manage

        path = Path(args.out) if args.out else manage.paths(SettingsService(s)).candidate
    if args.out and (problem := _abs_path(args.out)):
        print(f"--out: {problem}")
        return 2
    model, report = logistic.fit(rows, threshold=args.threshold)
    for line in report.lines():
        print(line)
    if model is None:
        print(f"no model written: need at least {logistic.MIN_LABELS} labels with both spam and ham "
              "in the training part")
        return 1
    if args.dry_run:
        print("dry run: the model file is not written")
        return 0
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    logistic.save(model, path)
    os.chmod(path, 0o644)  # weights only, nothing secret
    where = "" if args.out else " (candidate: Spam Detector → Model → Use the candidate)"
    print(f"model written: {path}{where}")
    return 0


def cmd_model_show(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    from gw.model import logistic
    from gw.settings import SettingsService

    with _session(cfg) as s:
        svc = SettingsService(s)
        path, shadow = Path(args.path or svc.get("model.path")), svc.get("model.shadow")
    try:
        model = logistic.load(path)
    except (OSError, ValueError) as exc:
        print(f"no usable model at {path}: {exc}")
        return 1
    r = model.get("report", {})
    print(f"{path}: trained {model.get('trained_at')}, threshold {model.get('threshold')}, shadow {shadow}")
    print(f"holdout: spam caught {r.get('tp')}, missed {r.get('fn')}, false positives {r.get('fp')}, "
          f"ham passed {r.get('tn')} (labels {r.get('labels')})")
    top = sorted(model["weights"].items(), key=lambda kv: -abs(kv[1]))[: args.top]
    for k, w in top:
        print(f"  {w:+.3f}  {k}")
    return 0


def cmd_model_candidate(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.model import manage

    with _session(cfg) as s:
        summary = manage.train_candidate(s)
    print(f"labels {summary['labels']} (spam {summary['spam']}), candidate "
          + ("written" if summary["written"] else f"not written: {summary['note']}"))
    return 0 if summary["written"] else 1


def cmd_model_apply(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.model import manage
    from gw.settings import SettingsService

    with _session(cfg) as s:
        print(manage.apply_candidate(SettingsService(s)))
    return 0


def cmd_model_revert(cfg: config.BootstrapConfig, _args: argparse.Namespace) -> int:
    from gw.model import manage
    from gw.settings import SettingsService

    with _session(cfg) as s:
        print(manage.revert(SettingsService(s)))
    return 0


def cmd_learn(cfg: config.BootstrapConfig, args: argparse.Namespace) -> int:
    """Postfix pipe of the learning port: 0 — learnt (or the port is off), 75 — retry later."""
    import sys
    import syslog

    from gw.mail.scanners import CheckUnavailable
    from gw.model import learn
    from gw.settings import SettingsService

    raw = sys.stdin.buffer.read()
    try:
        with _session(cfg) as s:
            # "learn": samples queued before the second port existed
            kind = "ham" if args.kind == "ham" else "spam"
            if SettingsService(s).get(learn.ENABLED[kind]) != "on":
                syslog.syslog(f"mkmg-learn queue_id={args.queue_id} result=ignored (learning port is off)")
                return 0
            label = learn.learn(s, raw, kind=kind)
    except CheckUnavailable as exc:
        syslog.syslog(f"mkmg-learn queue_id={args.queue_id} result=defer reason={exc}")
        return 75
    except Exception as exc:  # noqa: BLE001 — Postfix keeps the sample and retries
        syslog.syslog(f"mkmg-learn queue_id={args.queue_id} result=defer reason={type(exc).__name__}")
        return 75
    with contextlib.suppress(Exception):  # learnt already: a retry would add the label again
        syslog.syslog(f"mkmg-learn queue_id={args.queue_id} client={args.client} "
                      + (f"result=learnt label={label} {kind}" if label else "result=skipped (virus)"))
    return 0


def add_parsers(sub) -> None:
    lb = sub.add_parser("labels", help="labels from released / deleted spam (ADR-0015)")
    ls = lb.add_subparsers(dest="l_cmd", required=True)
    ls.add_parser("collect", help="collect new labels").set_defaults(func=cmd_labels_collect)
    ls.add_parser("stats", help="count labels").set_defaults(func=cmd_labels_stats)
    md = sub.add_parser("model", help="shadow spam model (ADR-0015): never changes a decision")
    ms = md.add_subparsers(dest="m_cmd", required=True)
    tr = ms.add_parser("train", help="train on the labels; report false positives on the latest 20 %%")
    tr.add_argument("--threshold", type=float, default=0.5)
    tr.add_argument("--out", help="model file (default: the candidate; Apply in the web uses it)")
    tr.add_argument("--dry-run", action="store_true", help="only the report")
    tr.set_defaults(func=cmd_model_train)
    sh = ms.add_parser("show", help="the model in use and its holdout numbers")
    sh.add_argument("--path")
    sh.add_argument("--top", type=int, default=15)
    sh.set_defaults(func=cmd_model_show)
    ms.add_parser("candidate", help="train a candidate next to the model in use (web: Train)").set_defaults(
        func=cmd_model_candidate)
    ms.add_parser("apply", help="use the candidate (web: Apply)").set_defaults(func=cmd_model_apply)
    ms.add_parser("revert", help="go back to the previous model (web: Go back)").set_defaults(
        func=cmd_model_revert)
    le = sub.add_parser("learn", help="Postfix pipe of the learning ports: the message on stdin is a sample")
    le.add_argument("--kind", default="spam")
    le.add_argument("--queue-id", default="-")
    le.add_argument("--client", default="-")
    le.set_defaults(func=cmd_learn)
