import pytest

from gw import config
from gw.gwid import is_gw_id, new_gw_id


def test_gw_id_format_and_uniqueness():
    ids = {new_gw_id() for _ in range(2000)}
    assert len(ids) == 2000
    assert all(is_gw_id(i) for i in ids)


def test_gw_id_sorts_by_time():
    assert new_gw_id(now_ms=1_000) < new_gw_id(now_ms=2_000)


@pytest.mark.parametrize("bad", ["", "gw-", "GW-0123456789abcdefghjkmn", "gw-0123456789abcdefghjkmi"])
def test_is_gw_id_rejects(bad):
    assert not is_gw_id(bad)


def test_config_defaults_listen_on_localhost_only():
    cfg = config.load({})
    assert cfg.web_host == "127.0.0.1"
    assert cfg.web_port == 8600
    assert "host=/run/postgresql" in cfg.database_url


@pytest.mark.parametrize("port", ["0", "70000", "abc"])
def test_config_bad_port(port):
    with pytest.raises(ValueError):
        config.load({"MKMG_WEB_PORT": port})


@pytest.mark.parametrize("host", ["0.0.0.0", "192.0.2.10", "::", "::1", "localhost"])
def test_config_rejects_non_loopback_host(host):
    with pytest.raises(ValueError):
        config.load({"MKMG_WEB_HOST": host})
