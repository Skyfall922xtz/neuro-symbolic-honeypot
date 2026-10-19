"""Regression tests for sweep five: control flow, expansion, filters, host facts.

Every test below pins a defect that was reproduced on the base commit, and every one of
them FAILS without the matching fix. The method is the project's standing one: a cross-
command contradiction, or a command answering the opposite of the question it was asked.
"""
from __future__ import annotations

import re

from gnsr.honeypot.live_session import VirtualHost, reset_machine_state


def host() -> VirtualHost:
    reset_machine_state()
    machine = VirtualHost()
    machine.run("printf 'alpha\\nbeta\\ngamma\\n' > /tmp/s.txt")
    machine.run("printf 'a 1\\nb 2\\nc 3\\n' > /tmp/a.txt")
    return machine


# ---------------------------------------------------------------- control flow


def test_elif_selects_the_branch_that_actually_matches() -> None:
    """`elif` was not a keyword: it stayed inside the then-branch as a command name.

    `if false; then echo A; elif true; then echo B; else echo C; fi` printed C — the
    construct answered the opposite of the question, in the same class as the
    `bool(parts[0])` bug that made `if false` take the then-branch.
    """
    machine = host()
    assert machine.run(
        "if false; then echo A; elif true; then echo B; else echo C; fi") == "B"
    assert machine.run("if true; then echo A; elif true; then echo B; fi") == "A"
    assert machine.run(
        "if false; then echo A; elif false; then echo B; else echo C; fi") == "C"
    assert machine.run(
        "x=3; if [ $x -eq 1 ]; then echo one; elif [ $x -eq 2 ]; then echo two; "
        "elif [ $x -eq 3 ]; then echo three; else echo many; fi") == "three"


def test_a_nested_construct_keeps_its_own_keywords() -> None:
    """The lazy regex tore a nested `if` apart and ran the wrong branch.

    For `if true; then if false; then echo A; else echo B; fi; fi` the regex captured the
    INNER if's `else echo B` as the OUTER else, so the answer was the empty string. The
    statement splitter now keeps each block intact.
    """
    machine = host()
    assert machine.run("if true; then if false; then echo A; else echo B; fi; fi") == "B"
    assert machine.run("if false; then if true; then echo A; else echo B; fi; fi") == ""
    assert machine.run(
        "for i in 1 2; do if [ $i -eq 1 ]; then echo one-$i; else echo two-$i; fi; "
        "done") == "one-1\ntwo-2"
    assert machine.run("if true; then for i in 1 2; do echo n$i; done; fi") == "n1\nn2"


def test_a_construct_after_another_command_runs_both() -> None:
    """`if true; then echo A; fi; echo AFTER` answered `bash: if: command not found`."""
    machine = host()
    assert machine.run("if false; then echo A; fi; echo AFTER") == "AFTER"
    assert machine.run("echo BEFORE; if true; then echo IN; fi") == "BEFORE\nIN"


def test_the_counting_for_loop_runs_and_increments() -> None:
    """`for ((i=0; i<3; i++)); do …; done` was not a construct at all.

    The `;` splitter tore it into `bash: for: command not found` and four more errors, and
    the `i++` update never reached the variable.
    """
    machine = host()
    assert machine.run("for ((i=0; i<3; i++)); do echo n$i; done") == "n0\nn1\nn2"
    assert machine.run(
        "s=0; for ((i=1; i<=4; i++)); do s=$((s+i)); done; echo $s") == "10"


def test_arithmetic_comparisons_and_the_ternary() -> None:
    """`$((3 > 2))` answered an EMPTY LINE, because the redirect parser ate the `>`.

    The expression fell back to its literal text when the token scan failed, and the
    redirect parser then treated `>` as a redirect with `2))` as its target — so the
    arithmetic produced nothing at all rather than 1 or 0.
    """
    machine = host()
    assert machine.run("echo $((3 > 2))") == "1"
    assert machine.run("echo $((3 < 2))") == "0"
    assert machine.run("echo $((3 >= 2))") == "1"
    assert machine.run("echo $((1 ? 11 : 22))") == "11"
    assert machine.run("echo $((0 ? 11 : 22))") == "22"
    assert machine.run("echo $((1 + 2))") == "3"          # the arithmetic still works


# ------------------------------------------------------- parameter expansion


def test_the_parameter_expansion_forms_an_attacker_types() -> None:
    """Four forms answered the empty string.

    `${X:1:3}` (substring), `${X/./_}` and `${X//./_}` (substitution) all produced
    nothing, and `${NOPE:=assigned}` returned the default WITHOUT assigning it, so the
    second `echo $NOPE` was empty too.
    """
    machine = host()
    assert machine.run("X=hello; echo ${X:1:3}") == "ell"
    assert machine.run("X=abcdef; echo ${X: -2}") == "ef"
    assert machine.run("X=path; echo ${X:2}") == "th"
    assert machine.run("X=a.b.c; echo ${X/./_}") == "a_b.c"
    assert machine.run("X=a.b.c; echo ${X//./_}") == "a_b_c"
    assert machine.run("echo ${NOPE:=assigned}; echo $NOPE") == "assigned\nassigned"
    # distinct names: `:=` ASSIGNS, so a later `${NOPE:-fallback}` correctly answers the
    # value it was given — the variable lives in the session.
    assert machine.run("echo ${OTHER:-fallback}") == "fallback"
    assert machine.run("X=set; echo ${X:-fallback}") == "set"


def test_a_shell_pattern_is_not_a_regex() -> None:
    """`${X/./_}` replaced the FIRST CHARACTER of the value.

    The pattern reached `re` as-is, and `.` matches anything in a regex — so `a.b.c`
    became `_.b.c` instead of `a_b.c`. In a shell pattern `.` is a literal dot.
    """
    machine = host()
    assert machine.run("X=a.b.c; echo ${X/b/B}") == "a.B.c"
    assert machine.run("X=hello; echo ${X/l/L}") == "heLlo"
    assert machine.run("X=hello; echo ${X//l/L}") == "heLLo"


def test_a_zero_padded_brace_range_stays_padded() -> None:
    """`echo {01..03}` printed `1 2 3`.

    bash zero-pads a range when an endpoint is written padded, and the width comes from
    the widest endpoint — it is what makes brace-generated names sort.
    """
    machine = host()
    assert machine.run("echo {01..03}") == "01 02 03"
    assert machine.run("echo {1..4}") == "1 2 3 4"
    assert machine.run("echo {a,b,c}") == "a b c"
    assert machine.run("echo pre{a,b}post") == "preapost prebpost"


def test_a_login_shell_names_itself() -> None:
    """`echo $0` answered an empty word; every shell prints its own name."""
    machine = host()
    assert machine.run("echo $0") == "-bash"


# --------------------------------------------------------------------- filters


def test_xargs_runs_the_command_it_is_given() -> None:
    """`xargs` echoed stdin — and `which xargs` insisted the binary existed.

    So `echo /etc/hostname | xargs cat` printed the PATH instead of the file. A tool the
    surface advertises must not be a no-op.
    """
    machine = host()
    assert machine.run('echo "a b" | xargs echo') == "a b"
    assert machine.run("echo /etc/hostname | xargs cat") == "web-01\n"
    assert machine.run('printf "a\\nb\\n" | xargs -n1 echo') == "a\nb"
    assert machine.run('printf "a\\nb\\n" | xargs -I{} echo "[{}]"') == "[a]\n[b]"


def test_sed_honours_an_address_range() -> None:
    """`sed -n '2,3p'` printed the WHOLE FILE.

    Only the single-address forms were handled, so a range request dumped the input
    instead of the two lines asked for — a wrong answer rather than a refusal.
    """
    machine = host()
    assert machine.run("sed -n '2,3p' /tmp/s.txt") == "beta\ngamma"
    assert machine.run("sed '2,3d' /tmp/s.txt") == "alpha"
    assert machine.run("sed -n '2p' /tmp/s.txt") == "beta"
    assert machine.run("sed 's/a/A/g' /tmp/s.txt") == "AlphA\nbetA\ngAmmA"


def test_awk_computes_rather_than_echoing() -> None:
    """`awk` echoed its input for the three most common one-liners.

    `{s+=$2} END {print s/NR}` printed 0 (NR was 0 inside END, so the average divided by
    zero), `$2>m {m=$2}` printed nothing (an unrecognised condition passed and the `=`
    assignment never ran), and `{printf "%s=%s\\n", $1, $2}` echoed the whole line
    because the print renderer did not understand a format string.
    """
    machine = host()
    assert machine.run("awk '{s+=$2} END {print s/NR}' /tmp/a.txt") == "2"
    assert machine.run("awk '$2>m {m=$2} END {print m}' /tmp/a.txt") == "3"
    assert machine.run(
        'awk \'{printf "%s=%s\\n", $1, $2}\' /tmp/a.txt') == "a=1\nb=2\nc=3"
    assert machine.run("awk -F: '{print $1}' /etc/passwd | head -1") == "root\n"
    assert machine.run("echo 'a b c' | awk '{print $2}'") == "b"


def test_the_coreutils_the_host_advertises_exist() -> None:
    """`nl`, `tac`, `rev` and `expand` were "command not found" on a box that ships them.

    `which nl` answered nothing too, so the tool did not exist as far as the surface was
    concerned — an inconsistency between the command table and the binary listing.
    """
    machine = host()
    assert machine.run("which nl") == "/usr/bin/nl"
    assert machine.run("nl /tmp/a.txt") == "     1\ta 1\n     2\tb 2\n     3\tc 3"
    assert machine.run("tac /tmp/a.txt") == "c 3\nb 2\na 1\n"
    assert machine.run("printf 'abc\\n' | rev") == "cba"
    assert machine.run("printf 'a\\tb\\n' | expand") == "a       b"


def test_sort_dash_c_checks_instead_of_sorting() -> None:
    """`sort -c` sorted-and-printed, so a disorder guard could never fire.

    The standard idiom `if sorted; then …` reads the EXIT STATUS; `sort -c` printed the
    file and answered 0 either way, and the disorder message was read as success by the
    status heuristic.
    """
    machine = host()
    assert machine.run("printf 'a\\nb\\n' | sort -c; echo $?") == "0"
    # GNU's marker is `FILE:LINE:`, with no space after the first colon.
    assert machine.run("printf 'b\\na\\n' | sort -c; echo $?") == \
        "sort: -:2: disorder: a\n1"


# ------------------------------------------------------------- host facts


def test_an_old_file_shows_its_year() -> None:
    """`ls -l` printed a time-of-day for every file, however old.

    GNU ls switches to `Mon DD  YYYY` once a file is more than about six months old — the
    year IS the signal that the file is old. 357 of the host's 492 baked-in files are
    older than that, so they all advertised a freshness they did not have, and `ls -l`
    contradicted `stat -c %y`, which names the year outright.
    """
    machine = host()
    stamps = set()
    for path in ("/etc/passwd", "/usr/bin/bash", "/var/log/syslog", "/etc/crontab"):
        row = machine.run(f"ls -l {path}")
        assert re.search(r"20\d\d", row), f"no year in {row!r}"
        epoch = int(machine.run(f"stat -c %Y {path}").strip())
        stamps.add(epoch)
        # the year ls shows is the year stat names
        assert machine.run(f"stat -c %y {path}")[:4] in row, path
    assert len(stamps) > 1
    # a file written just now keeps the recent form
    machine.run("touch /tmp/fresh")
    assert re.search(r"\d\d:\d\d", machine.run("ls -l /tmp/fresh"))


def test_find_predicates_that_were_unknown_options() -> None:
    """`-links`, `-regex` and `-printf` let their VALUES become the search root.

    The same trap `-size` and `-maxdepth` fell into: an unknown option's argument is
    parsed as a path, so `find /etc -links 2 -name passwd` searched a directory called
    "2" and answered NOTHING.
    """
    machine = host()
    machine.run("mkdir -p /tmp/fp")
    machine.run("printf '12345' > /tmp/fp/small")
    machine.run("printf 'aaaaaaaaaaaaaaaaaaaa' > /tmp/fp/twenty")
    assert machine.run('find /tmp/fp -regex ".*sm.ll"') == "/tmp/fp/small"
    assert machine.run(
        'find /tmp/fp -maxdepth 1 -name small -printf "%f\\n"') == "small\n"
    assert machine.run(
        'find /tmp/fp -maxdepth 1 -name small -printf "%p %s\\n"') == "/tmp/fp/small 5\n"
    assert machine.run('find /etc -maxdepth 1 -links 1 -name passwd') == "/etc/passwd"
    # GNU's own semantics: a directory's size is 4096, so +1k matches the directory
    assert machine.run("find /tmp/fp -size +1k") == "/tmp/fp"
