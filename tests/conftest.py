from __future__ import annotations

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gw.db.models import Base


@pytest.fixture()
def engine(tmp_path):
    eng = create_engine(f"sqlite:///{tmp_path / 'unit.db'}", future=True)
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


@pytest.fixture()
def session(engine):
    with sessionmaker(bind=engine, expire_on_commit=False)() as s:
        yield s


@pytest.fixture()
def factory(engine):
    return sessionmaker(bind=engine, expire_on_commit=False)


@pytest.fixture()
def starter(session):
    from gw.rules import store

    store.import_rules(session, store.starter_text(), "test", apply=True)
    return session


@pytest.fixture()
def vault(tmp_path):
    import os

    from gw.quarantine.store import Vault

    return Vault(tmp_path / "quarantine", os.urandom(32))


@pytest.fixture(autouse=True)
def _no_dmarc_dns(monkeypatch):
    """No test asks the real DNS: a domain without records unless the test brings its own resolver."""
    from gw.mail import dmarc

    monkeypatch.setattr(dmarc, "dns_txt", lambda _name, _timeout: [])


@pytest.fixture(autouse=True)
def _fresh_failed_sign_ins(monkeypatch):
    """The count of failed sign-ins of this minute belongs to the process: each test starts from zero."""
    from gw.web import auth

    monkeypatch.setattr(auth, "FAILED", auth._Failed())
