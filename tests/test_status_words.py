"""Every state of a message is written in words, in both languages."""

import re

import pytest

from gw.web.core import _env


@pytest.mark.parametrize("lang", ["en", "ru"])
@pytest.mark.parametrize("state", ["delivered", "blocked", "quarantined", "held", "pending", "filtering", "deferred",
                                   "released", "deleted", "expired", "passed", "split", "rejected", "tempfailed"])
def test_no_state_is_shown_as_a_code(lang, state):
    macro = _env(lang).from_string('{% from "macros.html" import status with context %}{{ status(s) }}')
    text = re.sub(r"<[^>]+>", "", macro.render(s=state)).strip()
    assert text and text != state
    assert lang == "en" or re.search("[а-я]", text)
