"""Task 4.20 — shell semantics: expansion, conditionals, redirection, exit status.

These are not tests of a reply being right or wrong. They are tests of the shell being a
shell. `echo $HOME` printing `$HOME` is not a subtle fidelity gap — it is one command away
from proving the host is fabricated, and it is the same class of defect as the original
`echo: command not found`.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.live_session import VirtualHost  # noqa: E402


@pytest.fixture()
def host() -> VirtualHost:
    return VirtualHost()


# --- variable expansion ------------------------------------------------------
def test_shell_variables_expand(host: VirtualHost) -> None:
    assert host.run("echo $HOME") == "/root"
    assert host.run("echo $USER") == "root"
    assert host.run("echo $SHELL") == "/bin/bash"
    assert host.run("echo ${HOME}") == "/root"
    assert host.run("echo $PWD") == "/root"


def test_an_unset_variable_expands_to_nothing(host: VirtualHost) -> None:
    assert host.run("echo [$NOPE]") == "[]"


def test_tilde_expands_like_bash(host: VirtualHost) -> None:
    assert host.run("echo ~") == "/root"
    assert host.run("echo ~deploy") == "/home/deploy"


def test_command_substitution_runs_the_inner_command(host: VirtualHost) -> None:
    assert host.run("echo $(whoami)") == "root"
    assert host.run("echo $(pwd)") == "/root"


def test_arithmetic_expansion(host: VirtualHost) -> None:
    assert host.run("echo $((2+2))") == "4"
    assert host.run("echo $(((2+3)*4))") == "20"
    assert host.run("echo $((7/2))") == "3"
    assert host.run("echo $((7%3))") == "1"


def test_arithmetic_is_parsed_not_evaluated(host: VirtualHost) -> None:
    """Nothing is executed; a division by zero names the error, as bash does.

    Round D: `$((1/0))` echoed the expression back, which is a silent wrong answer — bash
    prints `bash: 1/0: division by 0 (error token is "0")`. The parser is still hand-written
    (no eval), which the `__import__` case pins.
    """
    assert host.run("echo $((2+2))") == "4"
    assert "division by 0" in host.run("echo $((1/0))")
    assert "__import__" in host.run("echo $((__import__('os')))")


def test_single_quotes_suppress_expansion(host: VirtualHost) -> None:
    assert host.run("echo '$HOME'") == "$HOME"


def test_assignment_sets_a_variable(host: VirtualHost) -> None:
    assert host.run("X=1; echo $X") == "1"
    assert host.run("export FOO=bar; echo $FOO") == "bar"
    assert host.run("export FOO=bar; printenv FOO") == "bar"


def test_cd_updates_the_environment(host: VirtualHost) -> None:
    host.run("cd /etc")
    assert host.run("pwd") == "/etc"
    assert host.run("echo $PWD") == "/etc"
    assert host.run("echo $OLDPWD") == "/root"


def test_globs_expand(host: VirtualHost) -> None:
    out = host.run("echo /etc/*.conf")
    assert "/etc/nsswitch.conf" in out and "*" not in out


def test_env_and_expansion_cannot_disagree(host: VirtualHost) -> None:
    """`env` is rendered from the same dict expansion reads — one source, like dpkg."""
    path = host.run("echo $PATH")
    assert f"PATH={path}" in host.run("env")


# --- conditionals ------------------------------------------------------------
def test_or_runs_only_after_failure(host: VirtualHost) -> None:
    assert host.run("true || echo IMPOSSIBLE") == ""
    assert host.run("false || echo ran") == "ran"


def test_and_runs_only_after_success(host: VirtualHost) -> None:
    assert host.run("false && echo IMPOSSIBLE") == ""
    assert host.run("true && echo ran") == "ran"


def test_semicolon_always_runs_both(host: VirtualHost) -> None:
    assert host.run("true; echo ran") == "ran"
    assert host.run("false; echo ran") == "ran"


# --- exit status -------------------------------------------------------------
def test_exit_status_is_real(host: VirtualHost) -> None:
    assert host.run("true; echo $?") == "0"
    assert host.run("false; echo $?") == "1"
    assert host.run("ls /nonexistent; echo $?") == (
        "ls: cannot access '/nonexistent': No such file or directory\n1")
    assert host.run("which definitely-not-real; echo $?") == "1"
    assert host.run("which ls; echo $?") == "/usr/bin/ls\n0"


def test_grep_status_distinguishes_match_from_no_match(host: VirtualHost) -> None:
    assert host.run("grep root /etc/passwd; echo $?") .endswith("0")
    assert host.run("grep zzzz /etc/passwd; echo $?") == "1"


def test_test_sets_the_status(host: VirtualHost) -> None:
    assert host.run("test -d /etc; echo $?") == "0"
    assert host.run("test -d /nonexistent; echo $?") == "1"
    assert host.run("test -f /etc/passwd; echo $?") == "0"


# --- redirection -------------------------------------------------------------
def test_a_relative_redirect_resolves_against_the_cwd(host: VirtualHost) -> None:
    """Writing to the raw token stores a file the resolved path cannot read."""
    host.run("cd /tmp")
    host.run("echo probe-value > rel.txt")
    assert "probe-value" in host.run("cat /tmp/rel.txt")
    assert "probe-value" in host.run("cat rel.txt")


def test_append_accumulates(host: VirtualHost) -> None:
    host.run("cd /tmp")
    host.run("echo one > a.txt")
    host.run("echo two >> a.txt")
    assert host.run("cat /tmp/a.txt").split() == ["one", "two"]


def test_input_redirect_is_parsed(host: VirtualHost) -> None:
    out = host.run("cat < /etc/passwd")
    assert out.startswith("root:x:0:0")
    assert "<:" not in out


def test_a_missing_input_redirect_is_an_error(host: VirtualHost) -> None:
    assert "No such file" in host.run("cat < /nonexistent")


# --- multi-operand behaviour -------------------------------------------------
def test_cat_prints_every_operand_and_errors_for_the_missing(host: VirtualHost) -> None:
    out = host.run("cat /etc/hostname /nonexistent")
    assert "web-01" in out
    assert "cat: /nonexistent: No such file or directory" in out


def test_ls_lists_every_operand_and_errors_for_the_missing(host: VirtualHost) -> None:
    out = host.run("ls /etc /nonexistent")
    assert "passwd" in out
    assert "ls: cannot access '/nonexistent'" in out


# --- the identity model agrees with itself -----------------------------------
def test_identity_commands_agree(host: VirtualHost) -> None:
    assert host.run("id -u") == "0"
    assert host.run("id -un") == "root"
    assert host.run("groups") == "root"
    assert host.run("echo $UID") == "0"


def test_passwd_names_a_shell_that_exists(host: VirtualHost) -> None:
    """`/etc/passwd` says root's shell is /bin/bash, so /etc/shells must list it."""
    assert "/bin/bash" in host.run("cat /etc/shells")
    assert "/bin/bash" in host.run("grep root /etc/passwd")


def test_locale_is_consistent_with_the_environment(host: VirtualHost) -> None:
    assert "en_US.UTF-8" in host.run("locale")
    assert host.run("echo $LANG") == "en_US.UTF-8"


# ---------------------------------------------------------------------------
# Task 4.21 — a command that should fail must not succeed silently.
#
# From the round-3 live report: `chmod 999 /etc/passwd` answered silence with rc=0
# while every sibling error path (cat/ls/cd/rm/grep) matched GNU exactly. GNU chmod
# validates the mode before touching anything.
# ---------------------------------------------------------------------------
def test_chmod_validates_the_mode() -> None:
    host = VirtualHost()
    reply = host.run("chmod 999 /etc/passwd")
    assert "invalid mode" in reply
    assert host.run("chmod 999 /etc/passwd; echo $?").strip().endswith("1")
    # valid modes succeed silently, over both baked-in and session files
    assert host.run("chmod 644 /etc/passwd") == ""
    assert host.run("chmod u+x /etc/passwd") == ""
    assert host.run("touch /tmp/m; chmod 700 /tmp/m") == ""
    # GNU names the file when the target is missing
    assert "cannot access '/nonexistent'" in host.run("chmod 755 /nonexistent")


def test_chown_validates_the_owner() -> None:
    host = VirtualHost()
    # A NAME that no account table holds is the invalid case (Round A: the surface used to
    # accept any name-shaped string — and rejected NUMERIC specs, which GNU chown accepts).
    assert "invalid user" in host.run("chown nosuchuser /etc/passwd")
    assert host.run("chown nobody:nogroup /etc/passwd") == ""
    assert host.run("chown 1000:1000 /etc/passwd") == ""
