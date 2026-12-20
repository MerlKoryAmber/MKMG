"""Custom SpamAssassin scores from the console (owner 20.12.2026: in the other gateway only through local.cf)."""

from __future__ import annotations

import json

from gw.mail import services_conf
from gw.settings import SettingsService
from gw.settings import validators as v
from gw.web import setting_forms as sf


def test_scores_validated_and_rendered():
    assert v.sa_scores("BAYES_99=4.5 URIBL_BLACK=-1 T_LOCAL=0") is None
    for bad in ("BAYES_99", "BAYES 99=1", "X=abc", "X=101", "X=-100.5", "X=1 X=2", "X=nan", "bad-name=1",
                "X=1e2", "X=inf", "X=+1", "X=1.", "X=1;score Y 5", "X=1\nscore Y 5"):
        assert v.sa_scores(bad) is not None, bad
    cf = services_conf.render_spamassassin("", "BAYES_99=4.50 URIBL_BLACK=-1")
    assert cf.endswith("# custom scores (spam.custom_scores)\nscore BAYES_99 4.5\nscore URIBL_BLACK -1\n")
    assert "custom scores" not in services_conf.render_spamassassin("", "")


def test_grid_rows_with_comments():
    value, notes = sf.join_rows(sf.SCORES, [["BAYES_99", "4,5", "too spammy here"], ["", "1", ""]])
    assert value == "BAYES_99=4.5" and json.loads(notes) == {"bayes_99": "too spammy here"}
    assert sf.rows(sf.SCORES, value, notes) == [["BAYES_99", "4.5", "too spammy here"]]
    assert sf.apply_op(sf.SCORES, value, {"__op": "add", "c0": "URIBL_BLACK", "c1": "-1", "c2": ""}, notes)[0] \
        == "BAYES_99=4.5 URIBL_BLACK=-1"


def test_lint_failure_puts_the_previous_file_back(tmp_path, monkeypatch):
    sa = tmp_path / "mkmg.cf"
    sa.write_text("old\n", encoding="utf-8")
    monkeypatch.setattr(services_conf, "SA_CF", sa)
    calls = []

    def run(cmd, **_):
        calls.append(cmd)
        return type("R", (), {"returncode": 1 if cmd[:2] == ["spamassassin", "--lint"] else 0,
                              "stderr": "config: bad score", "stdout": ""})()

    ok, text = services_conf.apply({str(sa): "score BAD x\n"}, run=run)
    assert not ok and "put back" in text and sa.read_text(encoding="utf-8") == "old\n"
    assert ["systemctl", "reload-or-restart", "spamassassin"] not in calls  # spamd keeps the old rules
    sa.unlink()  # no file before: a file that fails the lint is removed again
    ok, _text = services_conf.apply({str(sa): "score BAD x\n"}, run=run)
    assert not ok and not sa.exists()


def test_console_scores_tab_saves_and_requests_apply(engine, starter, vault, tmp_path):
    from console_support import add_users, csrf, login, make_client

    add_users(starter)
    client, _host = make_client(engine, vault, tmp_path)
    login(client, "claude-admin")
    url = "/config/spam?tab=scores"
    page = client.get(url).text
    assert 'data-list-grid="spam.custom_scores"' in page and "other gateway" in page
    token = csrf(client, url)
    r = client.post(url, data={"csrf": token, "__key": "spam.custom_scores", "__op": "add", "c0": "BAYES_99",
                               "c1": "4.5", "c2": "claude note"}, follow_redirects=False)
    assert r.status_code == 303 and "ok=requested" in r.headers["location"]
    starter.expire_all()
    s = SettingsService(starter)
    assert s.get("spam.custom_scores") == "BAYES_99=4.5"
    assert json.loads(s.get("spam.custom_scores.comments")) == {"bayes_99": "claude note"}
    reqs = list((tmp_path / "data" / "requests").glob("*.json"))
    assert [json.loads(x.read_text())["kind"] for x in reqs] == ["apply"]
    bad = client.post(url, data={"csrf": token, "__key": "spam.custom_scores", "__op": "add", "c0": "BAD NAME",
                                 "c1": "1"})
    assert bad.status_code == 400 and 'value="BAD NAME"' in bad.text
