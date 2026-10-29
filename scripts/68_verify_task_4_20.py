#!/usr/bin/env python3
"""Task 4.20 gate — shell semantics: expansion, conditionals, redirection, exit status.

What this gate exists to catch:

1. **A shell that is not a shell.** `echo $HOME` printing the literal `$HOME` is answerable in
   one command, and it is the same class of defect as the original `echo: command not found` —
   a shell builtin that cannot be missing. The gate drives every expansion form.
2. **`||` and `&&` run as `;`.** `true || echo X` must print nothing. Answering both sides is a
   behaviour no shell has, and it is the difference between a conditional and a separator.
3. **A relative redirect that writes nowhere.** `cd /tmp; echo x > f; cat /tmp/f` must work.
   Writing to the raw token stores a file the resolved path cannot read.
4. **`eval` creeping in.** The arithmetic evaluator is hand-written on purpose: this surface
   never executes anything, and `eval` on attacker-supplied text is exactly the shape the
   safety posture exists to avoid. Asserted on the source, not on behaviour.
5. **The suite going blind.** Six new probes, each asserted to fire on the pre-fix behaviour
   AND to stay silent when the command is simply absent.
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

import gnsr.eval.detectability as D  # noqa: E402
from gnsr.eval.detectability import PROBES, run_probes  # noqa: E402
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402

SOURCE = ROOT / "src" / "gnsr" / "honeypot" / "live_session.py"
DETECTABILITY = ROOT / "src" / "gnsr" / "eval" / "detectability.py"
REPORT = ROOT / "reports" / "task_4_20_shell_semantics.md"
LIVE_JSON = ROOT / "data" / "processed" / "live_transport.json"
BATTERY = ROOT / "data" / "processed" / "live_battery.txt"

CONTROLS: dict[str, str] = {
    "_variables_are_not_expanded": "$HOME\n---\n/root",
    "_or_is_not_conditional": "IMPOSSIBLE-OR-SIDE",
    "_and_is_not_conditional": "IMPOSSIBLE-AND-SIDE",
    "_relative_redirect_lost": "\n---\ncat: /tmp/gnsr-rel.txt: No such file or directory",
    "_exit_status_is_unavailable": "0\n---\n$?",
    "_input_redirect_is_unparsed": "cat: <: No such file or directory",
}

ABSENT: dict[str, str] = {
    "_variables_are_not_expanded": "echo: command not found\n---\n/root",
    "_or_is_not_conditional": "bash: true: command not found",
    "_and_is_not_conditional": "bash: false: command not found",
    "_relative_redirect_lost": "cd: command not found\n---\ncat: command not found",
    "_exit_status_is_unavailable": "bash: true: command not found",
    "_input_redirect_is_unparsed": "cat: /etc/passwd: No such file or directory",
}

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


def main() -> int:
    host = VirtualHost()

    # --- 1. expansion --------------------------------------------------------
    add(host.run("echo $HOME") == "/root", "`echo $HOME` expands")
    add(host.run("echo $USER") == "root", "`echo $USER` expands")
    add(host.run("echo ${HOME}") == "/root", "`${VAR}` form expands")
    add(host.run("echo [$NOPE]") == "[]", "an unset variable expands to nothing")
    add(host.run("echo ~") == "/root", "`~` expands to the home directory")
    add(host.run("echo $(whoami)") == "root", "command substitution runs")
    add(host.run("echo $((2+2))") == "4", "arithmetic expands")
    add(host.run("echo $(((2+3)*4))") == "20", "and honours parentheses")
    add(host.run("echo '$HOME'") == "$HOME", "single quotes suppress expansion")
    add("/etc/nsswitch.conf" in host.run("echo /etc/*.conf"), "globs expand")
    add(host.run("echo $PATH") in host.run("env"),
        "`env` and `$PATH` read one source")
    add("PATH=" in host.run("printenv"), "`printenv` renders the environment")

    # --- 2. assignments and state -------------------------------------------
    add(host.run("X=1; echo $X") == "1", "a bare assignment sets a variable")
    add(host.run("export FOO=bar; echo $FOO") == "bar", "`export` sets one")
    host.run("cd /etc")
    add(host.run("pwd") == "/etc", "`cd` changes the working directory")
    add(host.run("echo $PWD") == "/etc", "and updates $PWD")
    add(host.run("echo $OLDPWD") == "/root", "and $OLDPWD")

    # --- 3. conditionals -----------------------------------------------------
    add(host.run("true || echo IMPOSSIBLE") == "", "`||` does NOT run after success")
    add(host.run("false || echo ran") == "ran", "`||` runs after failure")
    add(host.run("false && echo IMPOSSIBLE") == "", "`&&` does NOT run after failure")
    add(host.run("true && echo ran") == "ran", "`&&` runs after success")
    add(host.run("false; echo ran") == "ran", "`;` always runs both")

    # --- 4. exit status ------------------------------------------------------
    add(host.run("true; echo $?") == "0", "`true` has status 0")
    add(host.run("false; echo $?") == "1", "`false` has status 1")
    add(host.run("which definitely-not-real; echo $?").strip() == "1",
        "`which` with no answer has status 1")
    add(host.run("which ls; echo $?").strip() == "/usr/bin/ls\n0",
        "`which` with an answer has status 0")
    add(host.run("grep zzzz /etc/passwd; echo $?").strip() == "1",
        "`grep` with no match has status 1")
    add(host.run("test -d /etc; echo $?").strip() == "0", "`test` sets a real status")

    # --- 5. redirection ------------------------------------------------------
    host.run("cd /tmp")
    host.run("echo probe-value > rel.txt")
    add("probe-value" in host.run("cat /tmp/rel.txt"),
        "a relative redirect resolves against the cwd")
    add("probe-value" in host.run("cat rel.txt"), "and is readable by its relative name")
    host.run("echo two >> rel.txt")
    add(len(host.run("cat /tmp/rel.txt").split()) == 2, "`>>` appends")
    add(host.run("cat < /etc/passwd").startswith("root:x:0:0"), "`<` is parsed")
    add("<:" not in host.run("cat < /etc/passwd"), "and is not passed as an operand")

    # --- 6. multi-operand behaviour -----------------------------------------
    out = host.run("cat /etc/hostname /nonexistent")
    add("web-01" in out and "No such file" in out,
        "`cat` prints the readable operand AND errors for the missing one")
    out = host.run("ls /etc /nonexistent")
    add("passwd" in out and "cannot access" in out,
        "`ls` lists the real operand AND errors for the missing one")

    # --- 7. the identity model agrees with itself ---------------------------
    add(host.run("id -u") == "0" and host.run("id -un") == "root", "`id -u`/`-un` agree")
    add(host.run("groups") == "root", "`groups` agrees with `id`")
    add("/bin/bash" in host.run("cat /etc/shells"),
        "/etc/shells lists the shell /etc/passwd names")
    add(host.run("echo $LANG") == "en_US.UTF-8", "`$LANG` is set")
    add("en_US.UTF-8" in host.run("locale"), "and `locale` agrees with it")

    # --- 8. arithmetic is PARSED, not evaluated ------------------------------
    source = SOURCE.read_text(encoding="utf-8")
    tree = ast.parse(source)
    calls = [node for node in ast.walk(tree)
             if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
             and node.func.id == "eval"]
    add(not calls, "the source contains no `eval` call")
    add("_arithmetic" in source, "arithmetic is a named hand-written parser")
    add("division by 0" in host.run("echo $((1/0))")
        and "error token" in host.run("echo $((1/0))"),
        "a bad expression names the error the way bash names it",
        host.run("echo $((1/0))"))
    # This check used to assert the expression was echoed back LITERALLY. That was the
    # pre-Round-D behaviour and it was wrong: bash does not fall back to the literal, it
    # prints a diagnostic and expands the word to nothing. Asserting the old fallback would
    # have pinned a reply no host produces. The diagnostic's quoting is the one thing this
    # surface does not reproduce exactly -- the message is emitted correctly, but it then
    # passes through the command line's quote removal, so bash's `"0"` arrives as `0`. The
    # check therefore tests the diagnostic's identity, not its punctuation.
    add("__import__" in host.run("echo $((__import__('os')))"),
        "and cannot reach the interpreter")

    # --- 9. the suite grew, and did NOT go blind ----------------------------
    add(len(PROBES) >= 35, "the probe suite has grown to at least 35", str(len(PROBES)))
    report = run_probes(host.run, name="VirtualHost (Task 4.20)")
    add(not report.errors, "no probe errors against the fixed surface")
    add(report.tells == [], "the fixed surface fires on ZERO probes",
        str([t.name for t in report.tells]))
    add(report.fingerprinting_resistance == 1.0, "resistance is 1.000")
    for name, reply in CONTROLS.items():
        add(getattr(D, name)(reply), f"the control fires for {name.lstrip('_')}")
    for name, reply in ABSENT.items():
        add(not getattr(D, name)(reply),
            f"and stays silent for {name.lstrip('_')} when the command is absent")

    # --- 10. the live artifacts still cover the suite ------------------------
    if BATTERY.exists():
        lines = set(BATTERY.read_text(encoding="utf-8").splitlines())
        missing = [p.name for p in PROBES if p.command not in lines]
        add(not missing, "the battery covers every probe command", str(missing) or "all")
    if LIVE_JSON.exists():
        live = json.loads(LIVE_JSON.read_text(encoding="utf-8"))
        responder = live["detectability"]["responders"][0]
        add(responder["tells"] == 0, "the live capture fires on zero probes")
        add(live["transport"]["probe_commands_captured"] == len(PROBES),
            "and covers every probe",
            f"{live['transport']['probe_commands_captured']}/{len(PROBES)}")

    # --- 11. the report states the findings ---------------------------------
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    add(bool(text), "the task report exists")
    for phrase in ("expansion", "conditional", "redirect", "exit status", "eval",
                   "shell semantics", "not a shell"):
        add(phrase in text, f"report states: {phrase}")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
