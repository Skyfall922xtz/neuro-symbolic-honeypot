"""Sweep 6: shell builtins, `[[ ]]`, positional parameters, `test`'s exit status, and the
filters' string functions.

Every test below pins behaviour that was WRONG on the base commit, verified by stashing
the source fix and re-running (each of these fails there).
"""
from gnsr.honeypot.live_session import VirtualHost, reset_machine_state


# ------------------------------------------------------------------ [[ ]]

def test_double_bracket_conditional_works_at_all() -> None:
    """`[[ -f /etc/passwd ]]` answered `bash: [[: command not found`.

    `[[ ]]` is the conditional every modern bash script is written with, and the surface
    did not recognise the keyword at all. Worse, `[[ abc < abd ]]` was read as a redirect:
    the `<` was eaten and the answer was `bash: abd: No such file or directory`, which
    tells the attacker the surface is not a real shell.
    """
    host = VirtualHost()
    assert host.run("[[ -f /etc/passwd ]] && echo yes") == "yes"
    assert host.run("[[ -d /etc ]] && echo yes") == "yes"
    assert host.run("[[ -f /nope ]] || echo no") == "no"
    assert host.run("[[ abc < abd ]] && echo less") == "less"
    assert host.run("[[ abd < abc ]] || echo notless") == "notless"


def test_double_bracket_globs_and_regex() -> None:
    """Inside `[[ ]]` an unquoted right-hand side is a GLOB, and `=~` is a regex.

    Both failed with `command not found`, and `[` over-reaches: `[ a.c == a.c ]` compares
    strings while `[[ a.c == a.c ]]` also matches, because `.` is literal in a glob but
    matches anything in a regex — which is exactly why `${X/./_}` was wrong earlier.
    """
    host = VirtualHost()
    assert host.run("[[ passwd == p* ]] && echo globbed") == "globbed"
    assert host.run("[[ abc == a.c ]] || echo notliteral") == "notliteral"
    assert host.run("[[ a.c == a?c ]] && echo one") == "one"
    assert host.run("[[ abcdef =~ bcd ]] && echo hit") == "hit"
    assert host.run("[[ abc =~ ^b ]] || echo no") == "no"


def test_double_bracket_logic_operators() -> None:
    """`&&` and `||` INSIDE `[[ ]]` are the expression's own, not the shell's.

    They were split away before the expression was evaluated, so `[[ -f x && -d y ]]`
    answered `bash: -d: command not found` for its second half.
    """
    host = VirtualHost()
    assert host.run("[[ -f /etc/passwd && -d /etc ]] && echo both") == "both"
    assert host.run("[[ -f /nope || -d /etc ]] && echo either") == "either"
    assert host.run("[[ -n abc ]] && echo nonempty") == "nonempty"
    assert host.run("[[ -z '' ]] && echo empty") == "empty"
    assert host.run("if [[ -f /etc/passwd ]]; then echo HAS; else echo NOT; fi") == "HAS"


# ------------------------------------------------------------------ test / [

def test_the_single_bracket_test_sets_its_exit_status() -> None:
    """`[ 1 -eq 2 ] && echo YES` printed YES, and `[ 1 -eq 2 ]; echo $?` answered 0.

    Two defects in one command. The numeric operators were not implemented at all — `[`
    fell through to "is the first token non-empty", which is TRUE for "1" — and the
    predicate's verdict was then re-derived from the reply text, and an empty reply reads
    as success. So the most common guard in shell scripting took the wrong branch.
    """
    host = VirtualHost()
    assert host.run("[ 1 -eq 2 ] && echo YES || echo NO") == "NO"
    assert host.run("[ 1 -eq 1 ] && echo YES || echo NO") == "YES"
    assert host.run("[ 1 -eq 2 ]; echo $?") == "1"
    assert host.run("[ 1 -eq 1 ]; echo $?") == "0"
    assert host.run("[ 5 -gt 3 ]; echo $?") == "0"
    assert host.run("[ 5 -lt 3 ]; echo $?") == "1"
    assert host.run("[ 5 -ge 5 ]; echo $?") == "0"
    assert host.run("[ 4 -le 5 ]; echo $?") == "0"
    assert host.run("[ 4 -ne 5 ]; echo $?") == "0"


def test_test_still_answers_its_other_forms() -> None:
    """The other `[` forms must keep working — a wrong status is not the only way to break."""
    host = VirtualHost()
    assert host.run("[ -f /etc/passwd ]; echo $?") == "0"
    assert host.run("[ -f /nope ]; echo $?") == "1"
    assert host.run("[ -d /etc ]; echo $?") == "0"
    assert host.run("[ a = a ]; echo $?") == "0"
    assert host.run("[ a != b ]; echo $?") == "0"
    assert host.run("[ abc ]; echo $?") == "0"
    assert host.run("[ -n abc ]; echo $?") == "0"
    assert host.run("[ -z abc ]; echo $?") == "1"
    assert host.run("test 1 -eq 1; echo $?") == "0"
    assert host.run("test -f /etc/passwd; echo $?") == "0"
    # a NON-numeric operand is bash's own "integer expression expected"
    assert "integer expression expected" in host.run("[ 1 -eq abc ]")


# ------------------------------------------------------------------ loops

def test_until_runs_the_body_while_the_condition_fails() -> None:
    """`until` was `command not found`, and its loop never ran.

    `until` is `while` with the two verdicts swapped; without the keyword the whole
    construct answered three separate errors (`until`, `do`, `done`).
    """
    host = VirtualHost()
    assert host.run("i=0; until [ $i -ge 3 ]; do echo v$i; i=$((i+1)); done") == \
        "v0\nv1\nv2"
    assert host.run("i=0; until false; do i=$((i+1)); break; done; echo $i") == "1"


def test_break_and_continue_leave_the_loop() -> None:
    """`break` was `command not found`, so an `until false` loop ran to its ceiling.

    The flags were also left SET after the loop that consumed them, so the NEXT loop in
    the same session exited on its first iteration — one command poisoning the next.
    """
    host = VirtualHost()
    assert host.run(
        "i=0; until false; do i=$((i+1)); [ $i -ge 2 ] && break; done; echo $i") == "2"
    # the previous loop's break must not stop this one
    assert host.run("i=0; until false; do i=$((i+1)); [ $i -ge 3 ] && break; done; "
                    "echo $i") == "3"
    assert host.run("for i in 1 2 3 4; do [ $i -eq 2 ] && continue; echo n$i; done") == \
        "n1\nn3\nn4"


# ------------------------------------------------------------------ positional params

def test_positional_parameters_are_readable() -> None:
    """`set -- a b c; echo $1` answered an empty line and `$#` was hard-coded 0.

    Every script that reads its own arguments read nothing. `$*` and `$@` were not even
    recognised — they printed as literal text.
    """
    host = VirtualHost()
    host.run("set -- a b c")
    assert host.run("echo $1") == "a"
    assert host.run("echo $2") == "b"
    assert host.run("echo $#") == "3"
    assert host.run("echo $*") == "a b c"
    assert host.run('echo "$@"') == "a b c"


def test_shift_discards_from_the_front() -> None:
    """`shift` was `command not found` — the other half of reading arguments."""
    host = VirtualHost()
    host.run("set -- a b c d")
    host.run("shift")
    assert host.run("echo $1") == "b"
    assert host.run("echo $#") == "3"
    host.run("shift 2")
    assert host.run("echo $1") == "d"
    assert host.run("echo $#") == "1"


# ------------------------------------------------------------------ set

def test_set_flags_do_not_print_the_environment() -> None:
    """`set -e`, `set -x`, `set --` and `set -o` ALL printed the whole environment.

    A flag that dumps the environment and then does nothing is two defects: the flag is
    ignored, and the dump is a tell that no shell produces. `set -e; false; echo reached`
    printed the environment and then "reached" — the opposite of what the flag asks.
    """
    host = VirtualHost()
    assert host.run("set -e; false; echo reached") == ""
    assert host.run("set -e; true; echo ok") == "ok"
    assert "USER=" in host.run("set")          # the bare form still lists variables
    assert host.run("set -- a b; echo $1") == "a"
    assert host.run("set a b; echo $2") == "b"
    assert host.run("set -- a b; echo $#") == "2"


def test_set_x_traces_the_command_it_runs() -> None:
    """`set -x` printed the environment and traced nothing.

    bash traces each program of a PIPELINE to stderr before running it, so
    `set -x; echo hi 2>&1 | head -1` answers `+ echo hi`. The trace is written BEFORE the
    command runs, which is why a `set -x` typed while tracing is already on is itself
    traced, and the one that turns it on is not.
    """
    host = VirtualHost()
    assert host.run("set -x; echo hi 2>&1 | head -1") == "+ echo hi\n"
    # tracing is ON for the rest of this session: bash traces `set -x` itself here.
    assert host.run("set -x; echo hi") == "+ set -x\n+ echo hi\nhi"
    # a traced `set -o` prints `+ set -o` before its table, exactly as bash does
    assert host.run("set -o").startswith("+ set -o\nallexport      \toff")

    fresh = VirtualHost()
    assert fresh.run("set -x; echo hi") == "+ echo hi\nhi"


def test_set_o_lists_the_options_in_bashs_own_format() -> None:
    """The option table's columns and states are bash's, not a guess.

    bash prints `printf "%-15s\t%s\\n"`: the name padded to fifteen columns, then a TAB.
    The table was hand-spaced to sixteen columns with no tab, which is a byte-level
    difference from every real box, and `igncr` was missing entirely (27 rows for bash's
    28). A fabricated subset reads as a partial answer.
    """
    host = VirtualHost()
    table = host.run("set -o")
    assert "errexit        \toff" in table
    assert "xtrace         \toff" in table
    assert "braceexpand    \ton" in table
    assert "histexpand     \ton" in table
    # `interactive-comments` is wider than the column: bash follows it with a bare tab.
    assert "interactive-comments\ton" in table
    assert len(table.splitlines()) == 28


def test_set_o_reports_the_state_the_session_is_actually_in() -> None:
    """The table answered a STATIC default, so it contradicted the shell it describes.

    `set -e; set -o | grep errexit` answered `off` while the very next failing command
    aborted — a two-command contradiction, and the same class of defect as the environment
    dump this builtin replaced.
    """
    assert VirtualHost().run("set -e; set -o | grep errexit") == "errexit        \ton"
    assert VirtualHost().run("set -x; set -o | grep xtrace") == "xtrace         \ton"
    assert VirtualHost().run("set -e; set +e; set -o | grep errexit") == \
        "errexit        \toff"
    assert VirtualHost().run("set -o errexit; false; echo reached") == ""


def test_set_plus_forms_turn_a_flag_off_without_touching_the_parameters() -> None:
    """`set +e` and `set +x` were parsed as POSITIONAL PARAMETERS.

    `set +e` left errexit ON and put "+e" in `$1`: `set -e; set +e; false; echo reached`
    printed nothing, so a script that deliberately relaxes the shell had its next failure
    treated as fatal. `set +o` printed nothing at all and made `$#` 1. bash accepts a `+`
    form for every `-` form.
    """
    host = VirtualHost()
    assert host.run("set -e; set +e; false; echo reached") == "reached"
    assert host.run("set +e; echo $#") == "0"
    assert host.run("set -x; set +x; echo hi") == "+ set +x\nhi"
    # `set -` turns OFF -x/-v and is not a positional parameter
    assert host.run("set -x; set -; echo hi") == "+ set -\nhi"
    assert host.run("set -; echo $#") == "0"
    # an unknown option name is bash's error AND bash's status (2), not a silent success
    assert host.run("set -o nosuch; echo $?") == "bash: set: nosuch: invalid option name\n2"
    # `set +o` is the re-executable form of the same table.
    restore = host.run("set +o")
    assert "set +o allexport" in restore
    assert "set -o braceexpand" in restore
    assert len(restore.splitlines()) == 28
    assert host.run("set +o; echo $#") == restore + "0"


# ------------------------------------------------------------------ functions

def test_a_shell_function_runs_its_body() -> None:
    """`f() { echo hi; }; f` answered `bash: f(): command not found`.

    A user-defined function is how every script factors work; the surface had no concept
    of one. The definition must also not swallow what FOLLOWS it on the same line — that
    is how `f() { ...; }; f` is actually typed.
    """
    host = VirtualHost()
    assert host.run("f() { echo hi; }; f") == "hi"
    assert host.run("f() { echo hi; }; f; echo after") == "hi\nafter"
    assert host.run("greet() { echo hello $1; }; greet world") == "hello world"
    assert host.run("f() { echo $#; }; f a b c") == "3"


def test_a_function_has_its_own_locals_and_return_status() -> None:
    """`local` was `command not found`, and `return 3` left the status at 0.

    `local` made the variable global (there was no scope to put it in), and `return`
    could not report a status at all: the caller re-derived one from the function's reply
    text, and an empty reply reads as success.
    """
    host = VirtualHost()
    assert host.run("f() { local v=inner; echo $v; }; f; echo [$v]") == "inner\n[]"
    assert host.run("f() { return 3; }; f; echo $?") == "3"
    # statements after `return` do not run
    assert host.run("f() { echo a; return 1; echo b; }; f") == "a"


def test_a_function_can_be_defined_after_another_statement() -> None:
    """A definition was recognised only at offset 0 of the line.

    `x=out; f() { echo hi; }; f` — how a script defines a helper after setting up state —
    answered `bash: f(): command not found`, `bash: }: command not found`. A definition
    after a COMPLETED construct was lost too, which is why the scan tracks block depth
    rather than looking for a keyword anywhere in the prefix.
    """
    host = VirtualHost()
    assert host.run("x=out; f() { echo hi; }; f") == "hi"
    assert host.run("for i in 1 2; do echo $i; done; f() { echo z; }; f") == "1\n2\nz"
    # a body may contain a construct: the definition owns it, the construct does not
    assert host.run("x=1; f() { if true; then echo A; fi; }; f") == "A"
    # a definition INSIDE a construct body belongs to that construct
    assert host.run("if true; then f() { echo B; }; fi; f") == "B"
    # text inside quotes is not a definition
    assert host.run("echo 'f() { x; }'") == "f() { x; }"


def test_the_function_keyword_form_is_recognised() -> None:
    """`function f { ... }` was in the docstring but not in the regex.

    It answered `bash: function: command not found` — a keyword bash has accepted since
    before 2.0, and the form a lot of older scripts are written in.
    """
    host = VirtualHost()
    assert host.run("function f { echo hi; }; f") == "hi"
    assert host.run("function f() { echo hi; }; f") == "hi"


def test_a_malformed_command_answers_instead_of_raising() -> None:
    """The responder must always REPLY; two inputs raised out of it instead.

    `find /etc -links abc` called `int()` on the option's value — a live ValueError, added
    with `-links` itself — and `>> 2>&1 |` reached the redirect path with no pipeline stage
    and read `no_trailing_newline` unbound. An exception is the loudest tell a surface can
    emit: it is not a wrong answer, it is the absence of one, and it can end the session.
    """
    host = VirtualHost()
    assert host.run("find /etc -links abc -name passwd") == \
        "find: non-numeric argument to -links: 'abc'"
    assert host.run(">> 2>&1 |") == ""
    for command in ("|", ">>", "find /etc -links '' -name x", "find /etc -links -1 -name x"):
        assert isinstance(host.run(command), str)


def test_a_command_that_ends_in_a_newline_does_not_get_a_second_one() -> None:
    """`cat f; echo x` printed a BLANK LINE between the file and the echo.

    Outputs were joined with `"\\n".join(...)`, so a command whose stdout already ends in a
    newline (`cat`, `head`, `set -o`) was given another. `cat /etc/passwd; id` is one of the
    first compound commands anyone types, and no shell answers it with a blank line.
    """
    host = VirtualHost()
    assert host.run("printf 'a\\n' > /tmp/f; cat /tmp/f; echo x") == "a\nx"
    assert host.run("cat /etc/hostname; echo x") == "web-01\nx"
    # DOCUMENTED RESIDUAL: bash concatenates byte streams, so a file with NO trailing
    # newline runs straight into the next output ("ax"). A command's reply here is a string
    # with no byte-exactness flag, so the join cannot tell `cat` of such a file from `ls`,
    # whose output does end in a newline. The blank line this test is about is gone; this
    # one-character difference is the cost of a line-oriented reply model.
    assert host.run("printf 'a' > /tmp/g; cat /tmp/g; echo x") == "a\nx"


# ------------------------------------------------------------------ read

def test_read_splits_stdin_into_the_named_variables() -> None:
    """`read a b` assigned nothing: both variables came back empty.

    `read` is how a script consumes a heredoc or a pipe, and it was a silent no-op that
    returned exit 0 — so the script continued with empty values.
    """
    host = VirtualHost()
    assert host.run("read a b <<EOF\n1 2\nEOF\necho $a-$b") == "1-2"


# ------------------------------------------------------------------ silent builtins

def test_silent_builtins_exit_zero() -> None:
    """`hash`, `jobs` and `wait` were `command not found` (127).

    These are builtins that print NOTHING when they have nothing to report — no jobs, no
    history entry, no child — so an empty reply with exit 0 is the faithful answer, and
    127 for a builtin that exists on every box is a tell.
    """
    host = VirtualHost()
    assert host.run("hash; echo $?") == "0"
    assert host.run("jobs; echo $?") == "0"
    assert host.run("wait; echo $?") == "0"
    assert host.run("dirs") == "/root"
    assert host.run("ulimit -n") == "1024"


# ------------------------------------------------------------------ sudo -U

def test_sudo_l_describes_the_named_account() -> None:
    """`sudo -l -U daemon` answered with ROOT's privileges.

    `-U` names the account to describe. Answering with the invoking user's rights for a
    different user is misinformation an attacker reads as a successful privilege check,
    and the exit status was 0 where sudo exits 1.
    """
    host = VirtualHost()
    assert host.run("sudo -l -U daemon") == \
        "User daemon is not allowed to run sudo on web-01."
    assert host.run("sudo -l -U daemon >/dev/null 2>&1; echo $?") == "1"
    assert "(ALL : ALL) ALL" in host.run("sudo -l -U root")


# ------------------------------------------------------------------ sed

def test_sed_accepts_regex_and_last_line_addresses() -> None:
    """`sed -n '/beta/p'` printed the WHOLE FILE and `sed -n '$p'` printed all but the last.

    Only numeric addresses were understood, so the two addresses a reader reaches for
    first both produced dumps — a wrong answer, not a refusal, and one that dumps a file
    the caller asked to sample.
    """
    host = VirtualHost()
    host.run("printf 'alpha\\nbeta\\ngamma\\n' > /tmp/s.txt")
    assert host.run("sed -n '/beta/p' /tmp/s.txt") == "beta"
    assert host.run("sed -n '/^a/p' /tmp/s.txt") == "alpha"
    assert host.run("sed -n '$p' /tmp/s.txt") == "gamma"
    assert host.run("sed '/beta/d' /tmp/s.txt") == "alpha\ngamma"


def test_sed_transliterates() -> None:
    """`sed 'y/abc/xyz/'` returned its input unchanged.

    Transliteration is how a case-conversion pipeline is written, and a `y///` that does
    nothing looks like text that contained none of the source characters.
    """
    host = VirtualHost()
    assert host.run("echo abc | sed 'y/abc/xyz/'") == "xyz"
    assert host.run("echo ABC | sed 'y/ABC/abc/'") == "abc"


# ------------------------------------------------------------------ awk

def test_awk_has_the_string_functions() -> None:
    """`length()` printed 0, `substr()` printed its argument list, `toupper()` printed 0.

    The print renderer had no string function at all, and the comma inside a call was read
    as an argument-list separator — so `print substr($0,2,2)` rendered as `0 2 2`.
    """
    host = VirtualHost()
    host.run("printf 'a 1\\nb 2\\n' > /tmp/a.txt")
    assert host.run("awk '{print length($0)}' /tmp/a.txt") == "3\n3"
    assert host.run("awk '{print length($2)}' /tmp/a.txt") == "1\n1"
    assert host.run("awk '{print substr($0,2,2)}' /tmp/a.txt") == " 1\n 2"
    assert host.run("awk '{print substr($0,2)}' /tmp/a.txt") == " 1\n 2"
    assert host.run("awk '{print toupper($0)}' /tmp/a.txt") == "A 1\nB 2"
    assert host.run("awk '{print tolower($0)}' /tmp/a.txt") == "a 1\nb 2"
    assert host.run("awk '{print index($0,\"b\")}' /tmp/a.txt") == "0\n1"


def test_awk_assigns_a_field() -> None:
    """`awk '{$2="X"; print}'` printed the line unchanged.

    The assignment pattern covered whole VARIABLES only, so a field assignment never
    assigned — a filter that edits nothing is the same class of wrong answer as a
    substitution that substitutes nothing.
    """
    host = VirtualHost()
    host.run("printf 'a b\\nc d\\n' > /tmp/a.txt")
    assert host.run("awk '{$2=\"X\"; print}' /tmp/a.txt") == "a X\nc X"
    assert host.run("awk '{$1=\"Z\"; print}' /tmp/a.txt") == "Z b\nZ d"
    assert host.run("awk '{$2=\"X\"; print $1}' /tmp/a.txt") == "a\nc"


def test_awk_filters_on_a_regex() -> None:
    """`awk '/a/ {print "hit"}'` ran its action on EVERY line.

    An unrecognised condition returned True for all lines, so a regex filter matched
    input it should have skipped — the opposite of a filter that matches nothing.
    """
    host = VirtualHost()
    host.run("printf 'ax\\nby\\n' > /tmp/a.txt")
    assert host.run("awk '/a/ {print \"hit\"}' /tmp/a.txt") == "hit"
    assert host.run("awk '/zzz/ {print \"hit\"}' /tmp/a.txt") == ""
    assert host.run("awk '/b/ {print $1}' /tmp/a.txt") == "by"
