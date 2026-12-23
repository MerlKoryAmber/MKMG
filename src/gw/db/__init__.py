"""Database layer: models, engine/session helpers, migrations entry point."""

import gw.events  # noqa: E402, F401 — listeners: whichever process writes an event queues it (ADR-0039)
from gw.db.engine import make_engine, make_session_factory, ping, upgrade_to_head

__all__ = ["make_engine", "make_session_factory", "ping", "upgrade_to_head"]
