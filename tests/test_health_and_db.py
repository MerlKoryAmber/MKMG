from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect

import gw
from gw.db import upgrade_to_head
from gw.db.models import Base
from gw.web.app import create_app


def test_health_ok(engine):
    resp = TestClient(create_app(engine)).get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok", "version": gw.__version__, "component": "web", "db": "ok"}


def test_health_reports_db_down_with_503():
    dead = create_engine("postgresql+psycopg://nobody@127.0.0.1:1/none?connect_timeout=1")
    resp = TestClient(create_app(dead)).get("/health")
    assert resp.status_code == 503
    assert resp.json()["db"] == "error"


def test_migration_head_matches_models(tmp_path):
    url = f"sqlite:///{tmp_path / 'mig.db'}"
    upgrade_to_head(url)
    insp = inspect(create_engine(url))
    tables = [t for t in insp.get_table_names() if t != "alembic_version"]
    migrated = {t: {c["name"] for c in insp.get_columns(t)} for t in tables}
    modeled = {t.name: {c.name for c in t.columns} for t in Base.metadata.sorted_tables}
    assert migrated == modeled


def test_migration_is_idempotent(tmp_path):
    url = f"sqlite:///{tmp_path / 'mig2.db'}"
    upgrade_to_head(url)
    upgrade_to_head(url)  # second run must be a no-op, as install.sh runs it on every install


def test_recipient_status_has_server_default(tmp_path):
    from sqlalchemy import text

    url = f"sqlite:///{tmp_path / 'mig3.db'}"
    upgrade_to_head(url)
    eng = create_engine(url)
    with eng.begin() as c:
        c.execute(text("INSERT INTO messages (gw_id, received_at, port, direction) "
                       "VALUES ('gw-x', CURRENT_TIMESTAMP, 25, 'in')"))
        c.execute(text("INSERT INTO recipients (gw_id, address) VALUES ('gw-x', 'a@example.local')"))
        assert c.execute(text("SELECT status FROM recipients")).scalar_one() == "pending"
