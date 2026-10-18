"""Cross-command agreement: the third adversarial sweep (shell constructs and host facts).

Companion to `test_virtual_host_fidelity.py` and `test_shell_surface_agreement.py`. This
file covers the second sweep's territory — control flow, heredocs, multi-operand filters,
find predicates, and the database/host facts an attacker cross-checks in the first five
minutes. Every test fails on the commit before the fix; that is the bar for "genuine".
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.live_session import VirtualHost  # noqa: E402


def test_a_bare_command_condition_uses_its_exit_status() -> None:
    """`if false; then echo YES; else echo NO; fi` printed YES.

    `_test_condition` returned `bool(parts[0])` for a one-word condition, which is True for
    every non-empty word — so `false` and every real command in an `if` took the THEN
    branch. Anything longer than three words fell through to False, so `if grep -q root
    /etc/passwd` never fired either. The shell answered the opposite of the question in
    both directions.
    """
    host = VirtualHost()
    assert host.run("if true; then echo YES; else echo NO; fi").strip() == "YES"
    assert host.run("if false; then echo YES; else echo NO; fi").strip() == "NO"
    assert host.run("if grep -q root /etc/passwd; then echo FOUND; fi").strip() == "FOUND"
    assert host.run("if grep -q zzz /etc/passwd; then echo FOUND; else echo MISS; fi").strip() \
        == "MISS"
    assert host.run("if [ -f /nope ]; then echo A; else echo B; fi").strip() == "B"
    # a condition's own status must not leak into the next `$?`
    assert host.run("false; echo $?").strip() == "1"


def test_if_and_case_are_recognised_after_another_command() -> None:
    """`if true; then echo A; fi; echo AFTER` answered `bash: if: command not found`.

    `_IF_RE` was anchored, so a construct that was not the ENTIRE line never matched and the
    `;` split turned the KEYWORD into a command name. `if …; fi` without `else` is the most
    common form of the most common construct.
    """
    host = VirtualHost()
    assert host.run("if false; then echo A; fi; echo AFTER").strip() == "AFTER"
    assert host.run("if true; then echo A; fi; echo AFTER").strip() == "A\nAFTER"
    assert host.run("echo BEFORE; if false; then echo A; else echo B; fi").strip() \
        == "BEFORE\nB"
    assert host.run("case abc in a*) echo match;; *) echo no;; esac; echo END").strip() \
        == "match\nEND"


def test_a_heredoc_feeds_its_body_to_the_command() -> None:
    """`cat <<EOF` answered `bash: <EOF: No such file or directory`.

    A heredoc is how every installer and every script an attacker brings feeds a payload
    to a command, so an error names the unsupported construct in one line.
    """
    host = VirtualHost()
    assert host.run("cat <<EOF\nhello\nEOF") == "hello\n"
    assert host.run("cat <<EOF\na\nb\nEOF") == "a\nb\n"
    assert host.run("wc -l <<EOF\na\nb\nc\nEOF").strip() == "3"
    assert host.run("grep hello <<EOF\nhello\nbye\nEOF").strip() == "hello"
    # an unquoted heredoc expands; a quoted one is literal, and that difference is exactly
    # what a payload-carrying script relies on
    assert host.run("cat <<EOF\n$USER\nEOF") == "root\n"
    assert host.run("cat <<'EOF'\n$USER\nEOF") == "$USER\n"
    assert host.run("cat <<EOF > /tmp/hd.txt\npayload\nEOF") == ""
    assert host.run("cat /tmp/hd.txt") == "payload\n"


def test_ls_l_shows_the_owner_and_the_group() -> None:
    """`ls -l` printed the OWNER in BOTH the owner and group columns.

    `chown daemon f` produced `daemon:root daemon:root` — a row no `ls` can emit. The bug
    was invisible while everything on the box was owned by root, which is why it survived:
    the two columns agreed only because they were the same value.
    """
    host = VirtualHost()
    host.run("touch /tmp/owner")
    host.run("chown daemon /tmp/owner")
    row = host.run("ls -l /tmp/owner").split()
    assert row[2] == "daemon" and row[3] == "root", row
    host.run("chown deploy:www-data /tmp/owner")
    row = host.run("ls -l /tmp/owner").split()
    assert row[2] == "deploy" and row[3] == "www-data", row
    # the two columns must agree with stat
    assert host.run("stat -c %U:%G /tmp/owner").strip() == "deploy:www-data"
    # and a baked-in file is still root/root
    assert host.run("ls -l /etc/passwd").split()[2:4] == ["root", "root"]


def test_readlink_follows_the_whole_chain() -> None:
    """`readlink -f` resolved ONE hop, so it disagreed with `realpath`.

    `ln -s /tmp/orig /tmp/l1; ln -s /tmp/l1 /tmp/l2; readlink -f /tmp/l2` answered
    `/tmp/l1` while `realpath /tmp/l2` answered `/tmp/orig` — two commands, two answers
    about the same path.
    """
    host = VirtualHost()
    host.run("ln -s /tmp/orig /tmp/l1")
    host.run("ln -s /tmp/l1 /tmp/l2")
    assert host.run("readlink -f /tmp/l2").strip() == "/tmp/orig"
    assert host.run("realpath /tmp/l2").strip() == "/tmp/orig"
    assert host.run("readlink /tmp/l2").strip() == "/tmp/l1"


def test_head_and_tail_take_every_operand() -> None:
    """`head f1 f2` answered for f2 ONLY, with no `==> file <==` headers.

    The implementation read `operands[-1]`, so a file the command was explicitly given
    never appeared. A dropped operand is a different class from a slow one: the reply looks
    like a valid answer for the question you asked.
    """
    host = VirtualHost()
    host.run("printf 'a\\n' > /tmp/m1")
    host.run("printf 'b\\n' > /tmp/m2")
    for command in ("head -1 /tmp/m1 /tmp/m2", "tail -1 /tmp/m1 /tmp/m2"):
        output = host.run(command)
        assert "==> /tmp/m1 <==" in output and "==> /tmp/m2 <==" in output, (command, output)
        assert "a" in output and "b" in output, (command, output)
    # a single operand gets no header, exactly as GNU
    assert host.run("head -1 /tmp/m1") == "a\n"
    # and the count flag's value is not an operand
    assert host.run("tail -c 1 /tmp/m1") == "\n"
    assert host.run("head -c 2 /tmp/m1") == "a\n"


def test_grep_context_flags_change_the_answer() -> None:
    """`grep -A1` answered as if the flag were absent, and `grep -A 1` searched for "1".

    Two defects: the context flags were parsed and DISCARDED, and the flag's VALUE was left
    in the operand list, so `grep -A 1 root /etc/passwd` searched for the literal pattern
    "1". A flag that does not change the answer is decoration.
    """
    host = VirtualHost()
    host.run("printf 'x 3\\ny 1\\nz 2\\n' > /tmp/ctx")
    assert host.run("grep -A1 y /tmp/ctx") == "y 1\nz 2"
    assert host.run("grep -B1 y /tmp/ctx") == "x 3\ny 1"
    assert host.run("grep -C1 y /tmp/ctx") == "x 3\ny 1\nz 2"
    assert host.run("grep -A 1 y /tmp/ctx") == "y 1\nz 2"
    # GNU separates context lines with `-` and matches with `:` under `-n`
    assert host.run("grep -n -A1 y /tmp/ctx") == "2:y 1\n3-z 2"
    assert host.run("grep y /tmp/ctx") == "y 1"


def test_find_predicates_filter_and_execute() -> None:
    """`-size`, `-user`, `-group` and `-exec` were unknown options.

    Their VALUES became the search root — `find /tmp -size +1k` searched a directory called
    "+1k" and answered nothing — and `find … -exec ls {} \\;` printed the file list instead
    of the command's output. An option whose value is mistaken for the search root is the
    worst failure mode: it answers nothing at all.
    """
    host = VirtualHost()
    host.run("mkdir -p /tmp/fnd")
    host.run("printf '12345' > /tmp/fnd/small")
    host.run("printf '%0.sx' $(seq 1 2000) > /tmp/fnd/big")
    assert host.run("find /tmp/fnd -size +1k").split() == ["/tmp/fnd", "/tmp/fnd/big"]
    assert host.run("find /tmp/fnd -size -1k").split() == ["/tmp/fnd/small"]
    assert host.run("find /tmp/fnd -size +100c").split() == ["/tmp/fnd", "/tmp/fnd/big"]
    assert "/tmp/fnd/small" in host.run("find /tmp/fnd -user root").split()
    assert host.run("find /tmp/fnd -user nobody").strip() == ""
    assert host.run("find /tmp/fnd -type f -exec ls {} \\;").split() == ["big", "small"]
    assert host.run("find /tmp/fnd -name small -exec wc -c {} \\;").strip() \
        == "5 /tmp/fnd/small"


def test_every_account_the_passwd_table_names_exists() -> None:
    """Ten `/etc/passwd` rows pointed at homes and shells that do not exist.

    `getent passwd | wc -l` said 24 while `stat` denied two thirds of those accounts'
    homes. An attacker enumerating users and checking their home directories finds every
    system account broken, which is the LISTED ⇒ ANSWERABLE contradiction one level deeper.
    """
    host = VirtualHost()
    for line in host.run("cat /etc/passwd").splitlines():
        fields = line.split(":")
        if len(fields) < 7:
            continue
        for value in (fields[5], fields[6]):
            if value and value != "/nonexistent":
                assert "No such" not in host.run(f"stat {value}"), (fields[0], value)
    # the shells must be the real ones, not placeholders
    assert host.run("stat -c %a /bin/bash").strip() == "755"
    assert "No such" not in host.run("stat /bin/sync")
    assert "No such" not in host.run("stat /usr/sbin/nologin")


def test_df_and_proc_mounts_name_the_same_filesystems() -> None:
    """`df` listed five mount points `/proc/mounts` did not know about.

    Two views of the same kernel, five rows apart — and `/dev/shm` was mounted while the
    host could not `stat` the directory itself.
    """
    host = VirtualHost()
    mounts = {line.split()[1] for line in host.run("cat /proc/mounts").splitlines()
              if len(line.split()) > 1}
    df = {line.split()[-1] for line in host.run("df").splitlines()[1:] if line.split()}
    # df and /proc/mounts cover the same set, minus the pseudo-filesystems df does not print
    assert df - mounts == set(), sorted(df - mounts)
    assert {"/proc", "/sys"} <= mounts - df
    # every mount point must be a directory the host can actually serve
    for point in mounts:
        assert point == "/" or "No such" not in host.run(f"stat {point}"), point
    assert "No such" not in host.run("stat /dev/shm")
    assert "No such" not in host.run("stat /run/user/0")
    assert "No such" not in host.run("stat /boot/efi")
