"""The installer: one command without parameters, the questions of scripts/install-menu.sh (owner 25.12.2026)."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
bash = pytest.mark.skipif(sys.platform == "win32" or not shutil.which("bash"), reason="needs bash of Linux")


def sh(code: str, typed: str = "") -> subprocess.CompletedProcess:
    return subprocess.run(["bash", "-euo", "pipefail", "-c", f"source '{ROOT}/scripts/install-menu.sh'; MKMG=/none; {code}"],
                          input=typed.encode(), capture_output=True, timeout=20, check=False)


@bash
@pytest.mark.parametrize("typed,kept", [
    ("10.0.0.5", "[10.0.0.5]:25"), ("mail.example.org:2525", "[mail.example.org]:2525"), ("[10.0.0.5]:26", "[10.0.0.5]:26"),
    ("exchange", "[exchange]:25"), ("10.0.0.5:0", ""), ("10.0.0.5:99999", ""), ("a b", ""), ("x;reboot", ""), ("host:", "")])
def test_mail_server_as_a_person_types_it(typed, kept):
    from gw.settings import validators

    out = sh(f"hop '{typed}' || true").stdout.decode().strip()
    assert out == kept and (not kept or validators.next_hop(kept) is None)


@bash
@pytest.mark.parametrize("name,good", [("mx.example.org", True), ("mx", False), ("-a.example.org", False),
                                       ("a..org", False), ("пример.рф", False), ("$(reboot).org", False)])
def test_full_names(name, good):
    assert (sh(f"is_fqdn '{name}'").returncode == 0) is good


@bash
def test_the_questions_of_a_usual_installation():
    typed = ("1\nmx\nmx.example.org\nexample.org, example.com\n10.0.0.5\n"
             "Bad Name\nAdmin\nshort\nclaude-long-pass\nother\nclaude-long-pass\nclaude-long-pass\ny\n")
    r = sh("systemctl() { return 1; }; TEST_SINK=0; DEV_PWLESS=; OPEN_FW=0; first_install; "
           'echo; printf "<%s>\\n" "$A_HOST" "$A_DOMAINS" "$A_NEXT" "$A_ADMIN" "$A_PW" '
           '"$TEST_SINK$DEV_PWLESS"', typed)
    out = r.stdout.decode()
    assert r.returncode == 0, r.stderr.decode()
    assert re.findall(r"^<(.*)>$", out, re.M) == [
        "mx.example.org", "example.org example.com", "[10.0.0.5]:25", "admin", "claude-long-pass", "0"]
    shown = out.split("\n<")[0]
    assert "claude-long-pass" not in shown and "Active Directory" not in shown  # no password on the screen


@bash
def test_the_lab_asks_less_and_keeps_mail_inside():
    r = sh("systemctl() { return 1; }; TEST_SINK=0; DEV_PWLESS=; OPEN_FW=0; first_install; "
           'echo; echo "<$A_NEXT $TEST_SINK $DEV_PWLESS $A_LAB ${#A_PW}>"; echo "<$A_DOMAINS>"', "2\ngw.example.org\nпример.рф example.org\n\n")
    assert r.returncode == 0, r.stderr.decode()
    assert "<xn--e1afmkfd.xn--p1ai example.org>" in r.stdout.decode()
    assert re.search(r"^<\[127\.0\.0\.1\]:2526 1 on 1 (2\d|3\d)>$", r.stdout.decode(), re.M)


@bash
@pytest.mark.parametrize("typed", ["0\n", "1\ngw.example.org\n\n\nclaude\nclaude-long-pass\nclaude-long-pass\nn\n", "1\n"])
def test_leaving_the_menu_installs_nothing(typed):
    r = sh("systemctl() { return 1; }; TEST_SINK=0; DEV_PWLESS=; OPEN_FW=0; first_install; echo REACHED", typed)
    assert r.returncode in (0, 130) and b"REACHED" not in r.stdout


FAKE = """
mkdir -p "$T"; cat > "$T/mkmg" <<'X'
#!/bin/bash
f="$(dirname "$0")/s.$3"
case "$1 $2" in
  "settings get") [[ -f "$f" ]] && cat "$f" || echo '""' ;;
  "settings set") echo "SET $3=$4" >> "$(dirname "$0")/log"; [[ "$4" != refused* ]] ;;
  "users list") printf 'admin\\taudit\\tdisabled\\t\\n' ;;
  *) echo "$*" >> "$(dirname "$0")/log" ;;
esac
X
chmod +x "$T/mkmg"; MKMG="$T/mkmg"; UI_OUT=1; systemctl() { :; }; sleep() { :; }; ss() { echo listening; }
"""


@bash
def test_enter_on_every_question_changes_nothing(tmp_path):
    """The settings of a working gateway, also in forms this menu does not write itself."""
    import json

    have = {"mail.hostname": "mx.example.org", "mail.relay_domains": "example.org\nexample.com",
            "mail.inbound_next_hop": "mail.example.org", "ad.servers": "dc1.example.org",
            "ad.base_dn": "OU=Почта,DC=example,DC=org", "ad.bind_user": "EXAMPLE\\nikita", "mail.port_in": 25}
    for k, v in have.items():
        (tmp_path / f"s.{k}").write_text(json.dumps(v), encoding="utf-8")
    r = sh(f"T='{tmp_path}'; {FAKE} UPDATE=1; mail_settings", "\n" * 4)
    log = (tmp_path / "log").read_text(encoding="utf-8").splitlines()
    assert r.returncode == 0, r.stderr.decode()
    assert log == ["postfix apply"], r.stdout.decode()  # no setting is written


@bash
def test_ad_is_left_to_the_console(tmp_path):
    r = sh(f"T='{tmp_path}'; {FAKE} UPDATE=0; apply_answers; UPDATE=1; A_HOST=mx.example.org; apply_answers")
    log = (tmp_path / "log").read_text(encoding="utf-8").splitlines()
    assert r.returncode == 0 and log == ["SET mail.hostname=mx.example.org"]
    menu = (ROOT / "scripts/install-menu.sh").read_text(encoding="utf-8")
    assert "ad." not in menu.replace("read.", "")


@bash
def test_an_account_there_is_becomes_an_administrator(tmp_path):
    r = sh(f"T='{tmp_path}'; {FAKE} set_admin admin claude-long-pass; set_admin new claude-long-pass")
    log = (tmp_path / "log").read_text(encoding="utf-8").splitlines()
    assert r.returncode == 0 and [ln.split(" --")[0] for ln in log] == [
        "users passwd admin", "users set admin", "users add new"]
    assert "--role admin --enable" in log[1] and "claude-long-pass" not in "".join(log)


@bash
def test_the_menu_of_the_gateway(tmp_path):
    """Every item leads back to the menu; an update leaves it; a restore asks twice."""
    import json

    (tmp_path / "bk").mkdir()
    for n in ("mkmg-20261224-000700.tgz", "mkmg-20261225-000700.tgz", "other.txt"):
        (tmp_path / "bk" / n).touch()
    (tmp_path / "s.backup.dir").write_text(json.dumps(str(tmp_path / "bk")))
    go = f"T='{tmp_path}'; {FAKE} journalctl() {{ echo JOURNAL $*; }}; LANG_FILE=$T/lang; UPDATE=1; installed_menu; echo UPDATED"
    typed = "9\n\n10\n1\ny\nn\n\n10\n2\ny\ny\n\n8\n1\n\n11\n2\n12\n08\n0\n\n1\n"
    r = sh(go, typed)
    out = r.stdout.decode()
    assert r.returncode == 0, r.stderr.decode()
    assert (tmp_path / "log").read_text().splitlines() == [
        "backup run", "backup restore mkmg-20261225-000700.tgz --part rules config",
        "backup restore mkmg-20261224-000700.tgz --part rules config",
        "backup restore mkmg-20261224-000700.tgz --part rules config --apply"]
    assert "JOURNAL -u postfix" in out and "from 0 to 11" in out and out.rstrip().endswith("UPDATED")
    assert (tmp_path / "lang").read_text().strip() == "en" and "Restore from a backup" in out
    r = sh(go, "0\n")
    assert r.returncode == 0 and "UPDATED" not in r.stdout.decode()


def test_the_command_of_the_menu_hides_no_other():
    """`mkmg status` opens the menu's part: a command of the same name in the program would never be reached."""
    from gw.cli import build_parser

    text = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    words = set(re.search(r"^  (menu\|[a-z|]+)\)", text, re.M)[1].split("|"))
    have = next(a.choices for a in build_parser()._actions if getattr(a, "choices", None) and isinstance(a.choices, dict))
    assert len(words) == 7 and not words & set(have)
    menu = (ROOT / "scripts/mkmg-menu.sh").read_text(encoding="utf-8")
    assert all(re.search(rf"^  {w}\)", menu, re.M) for w in words)


@bash
def test_problems_are_shown_instead_of_success():
    r = sh('LOG=/x; UI_OUT=1; UPDATE=1; problem "Антивирус не запустился" "clamd is down"; farewell')
    out = r.stdout.decode()
    assert "Антивирус не запустился" in out and "работает" not in out.replace("не всё работает", "")


@bash
def test_a_new_gateway_is_never_made_without_the_questions(tmp_path):
    """No terminal and no parameters: the script stops before it touches anything."""
    text = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    head = text[:text.index("cd /  # runuser")].replace("[[ $EUID -eq 0 ]]", "true")
    head = "\n".join(ln for ln in head.split("\n") if "almalinux-release" not in ln)
    (tmp_path / "install.sh").write_text(head + "\necho REACHED\n", encoding="utf-8")
    for name in ("mkmg-1-py3-none-any.whl", "get.sh", "mkmg-menu.sh"):
        (tmp_path / name).touch()
    menu = (ROOT / "scripts/install-menu.sh").read_text(encoding="utf-8").replace("/opt/mkmg/", "/none/mkmg/")
    (tmp_path / "install-menu.sh").write_text(menu, encoding="utf-8")
    run = lambda *a: subprocess.run(["bash", str(tmp_path / "install.sh"), *a], stdin=subprocess.DEVNULL,  # noqa: E731
                                    capture_output=True, timeout=20, check=False)
    assert run().returncode == 2 and b"REACHED" not in run().stdout
    assert b"REACHED" in run("--unattended").stdout


def test_nothing_needs_parameters_and_the_package_is_whole():
    install = (ROOT / "scripts/install.sh").read_text(encoding="utf-8")
    assert "--wheel <file> is required" not in install and 'pip" wheel' in install
    package = (ROOT / "tools/package.ps1").read_text(encoding="utf-8")
    assert "install-menu.sh" in package and "install-libs.sh" in package and "mkmg-menu.sh" in package and "get.sh" in package
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    link = re.search(r"https://raw\.githubusercontent\.com/\S+/main/(\S+?)\)", readme)
    assert link and (ROOT / link[1]).is_file() and "--wheel" not in readme
    menu = (ROOT / "scripts/install-menu.sh").read_text(encoding="utf-8")
    assert not re.search(r"(?<!is-)set -x", menu + install)  # a password never gets into the log
