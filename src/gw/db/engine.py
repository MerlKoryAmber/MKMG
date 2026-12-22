from __future__ import annotations

from importlib.resources import files

from alembic import command
from alembic.config import Config
from sqlalchemy import Engine, create_engine, event, text
from sqlalchemy.orm import Session, sessionmaker


def storable(value):
    """Text PostgreSQL takes: no NUL, no half of a surrogate pair. Names and subjects come from strangers;
    a refused row would be exit 75 on every attempt, until the queue lifetime ends. Envelope addresses never
    change here: the filter defers a message whose addresses this would alter (``filter._run``)."""
    if not isinstance(value, str) or (value.isascii() and "\0" not in value):
        return value
    return value.replace("\0", "").encode("utf-8", "replace").decode("utf-8")


def _row(params):
    if isinstance(params, dict):
        return {k: storable(v) for k, v in params.items()}
    return tuple(storable(v) for v in params)


def _storable_params(_conn, _cursor, statement, parameters, _context, _executemany):
    # by shape, not by the flag: many rows in one INSERT come as one flat row with the flag set
    if parameters and not isinstance(parameters, dict) and isinstance(parameters[0], (dict, tuple, list)):
        return statement, [_row(p) for p in parameters]
    return statement, _row(parameters) if parameters else parameters


def make_engine(url: str) -> Engine:
    # pool_pre_ping: a restarted PostgreSQL must not leave dead connections that turn into
    # errors on the mail path (which must answer 4xx, never lose the message).
    # hide_parameters: the text of an error goes to the journal; addresses and subjects do not (ADR-0025).
    engine = create_engine(url, pool_pre_ping=True, future=True, hide_parameters=True)
    event.listen(engine, "before_cursor_execute", _storable_params, retval=True)
    return engine


def make_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, expire_on_commit=False)


def ping(engine: Engine) -> bool:
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        return True
    except Exception:  # noqa: BLE001 — health must report, not raise
        return False


def alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(files("gw") / "migrations"))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))
    return cfg


def upgrade_to_head(url: str) -> None:
    command.upgrade(alembic_config(url), "head")
