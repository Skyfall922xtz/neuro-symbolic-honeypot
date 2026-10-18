"""Cross-command agreement on the fake host: the second adversarial sweep.

Every test here pins a pair of commands that MUST agree on a real Ubuntu 22.04 host and
did not. The pattern that found them was mechanical — drive the surface with pairs and
report disagreements — and it is cheap because it is exactly what an attacker does: two
commands, no hypothesis, one contradiction.

Each test fails on the commit before the fix. That is the bar for "genuine": a bug report
without a failing reproduction is a guess.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.live_session import VirtualHost  # noqa: E402


def test_a_redirect_to_dev_null_does_not_reset_the_exit_status() -> None:
    """`false >/dev/null 2>&1 && echo YES` printed YES.

    The `/dev/null` branch forced `last_status = 0` after the command had already set it,
    so `cmd >/dev/null 2>&1; echo $?` ALWAYS answered 0 and every `&&` guard took the
    success branch. Suppressing output is the most common idiom in shell scripting, so a
    single command exposed it: `false >/dev/null 2>&1 && echo alive`.
    """
    host = VirtualHost()
    assert host.run("false >/dev/null 2>&1; echo $?").strip() == "1"
    assert host.run("true >/dev/null 2>&1; echo $?").strip() == "0"
    assert host.run("cat /tmp/nope >/dev/null 2>&1; echo $?").strip() == "1"
    assert host.run("nosuchcmd >/dev/null 2>&1; echo $?").strip() == "127"
    assert host.run("false >/dev/null 2>&1 && echo YES || echo NO").strip() == "NO"
    assert host.run("true >/dev/null 2>&1 && echo YES || echo NO").strip() == "YES"


def test_mkdir_p_creates_every_missing_parent() -> None:
    """`mkdir -p /tmp/a/b/c` created only `/tmp/a/b/c`.

    `stat /tmp/a` said "No such file" while `ls /tmp/a` listed its child and
    `cd /tmp/a` failed — one flag, three commands, three answers. A real `mkdir -p`
    creates every component, which is the entire point of the flag.
    """
    host = VirtualHost()
    assert host.run("mkdir -p /tmp/a/b/c") == ""
    for path in ("/tmp/a", "/tmp/a/b", "/tmp/a/b/c"):
        assert "No such" not in host.run(f"stat {path}"), path
    assert host.run("cd /tmp/a && pwd").strip() == "/tmp/a"
    assert "No such" not in host.run("echo hi > /tmp/a/b/c/f") + host.run("cat /tmp/a/b/c/f")
    # idempotent, and it refuses to build through a FILE
    assert host.run("mkdir -p /tmp/a/b/c") == ""
    assert "Not a directory" in host.run("mkdir -p /etc/passwd/x")


def test_usrmerge_paths_resolve_the_same_way_in_every_command() -> None:
    """`cat /bin/bash` worked; `ls`, `md5sum`, `file`, `find` and `test -f` denied it.

    On Ubuntu 22.04 `/bin` IS `/usr/bin`, so every tool reaches `/usr/bin/bash`. Only
    `cat` and `stat` followed the link; the rest resolved the path lexically, so the
    surface served a binary that `[ -f /bin/bash ]` said did not exist. `test -f` is how
    every installer and privilege-escalation script probes.
    """
    host = VirtualHost()
    assert host.run("cat /bin/bash").startswith("\x7fELF")
    assert "No such" not in host.run("ls /bin/bash")
    assert "No such" not in host.run("ls -l /bin/bash")
    assert "No such" not in host.run("md5sum /bin/bash")
    assert "No such" not in host.run("file /bin/bash")
    assert host.run("find /bin -name bash").strip() == "/bin/bash"
    assert host.run("test -f /bin/bash; echo $?").strip() == "0"
    assert host.run("test -f /bin/bash && echo yes").strip() == "yes"
    # the LINK is still a link: lstat semantics for -d and for `stat` without -L
    assert "-> usr/bin" in host.run("ls -ld /bin")
    assert host.run("stat -c %F /bin").strip() == "symbolic link"
    assert host.run("stat -L -c %F /bin").strip() == "directory"
    assert host.run("readlink /bin").strip() == "usr/bin"
    # and a file UNDER the link reports the target's metadata, not a link's
    assert host.run("stat -c %F /bin/awk").strip() == "regular file"
    assert host.run("wc -c /bin/bash").split()[0] == host.run("stat -c %s /bin/bash").strip()


def test_a_reader_fails_on_a_missing_file_instead_of_answering_zero() -> None:
    """`wc -c /tmp/nope` answered "0 /tmp/nope" with exit 0.

    A confident zero for a path that does not exist is indistinguishable from an empty
    file, and `wc -c` is a standard existence test. `head`, `tail`, `du`, `uniq`, `sed`
    and `awk` all did the same; `grep -c` dropped its error line entirely.
    """
    host = VirtualHost()
    for command, marker in (
        ("wc -c /tmp/nope", "No such file"),
        ("head /tmp/nope", "No such file"),
        ("tail /tmp/nope", "No such file"),
        ("du /tmp/nope", "No such file"),
        ("uniq /tmp/nope", "No such file"),
        ("sed -n 1p /tmp/nope", "No such file"),
        ("awk '{print}' /tmp/nope", "No such file"),
        ("grep -c . /tmp/nope", "No such file"),
    ):
        output = host.run(command)
        assert marker in output, (command, output)
        assert host.run(f"{command}; echo $?").strip().splitlines()[-1] != "0", command
    # a file that IS empty still answers zero, so the two cases stay distinguishable
    host.run("touch /tmp/empty")
    assert host.run("wc -c /tmp/empty").split()[0] == "0"
    assert "No such" not in host.run("wc -c /tmp/empty")


def test_a_glob_does_not_match_a_leading_dot() -> None:
    """`echo /tmp/g/*` listed `.hid`, which no shell does.

    `*` never matches a leading dot; only a pattern that starts with `.` does. The glob
    also contradicted `ls`, which hides dotfiles, so one directory had two member sets
    depending on which command asked.
    """
    host = VirtualHost()
    host.run("mkdir /tmp/g")
    host.run("touch /tmp/g/vis /tmp/g/.hid")
    assert host.run("echo /tmp/g/*").split() == ["/tmp/g/vis"]
    assert host.run("echo /tmp/g/.*").split() == ["/tmp/g/.hid"]
    assert host.run("echo /tmp/g/.h*").split() == ["/tmp/g/.hid"]
    # the glob and the listing now read one source
    listed = sorted(host.run("ls /tmp/g").split())
    globbed = sorted(entry.rsplit("/", 1)[-1] for entry in host.run("echo /tmp/g/*").split())
    assert listed == globbed


def test_tar_archives_and_restores_the_tree_it_was_given() -> None:
    """`tar czf` wrote a fixed 35-byte stub; `tar x` restored nothing and exited 0.

    The stub meant a one-byte file and a whole tree produced the same archive size, and
    `tar t` could only echo the top-level operands because the members were never
    written. Extraction then created EMPTY files at the ORIGINAL absolute paths — silent
    data loss, which is worse than a missing feature because it reports success.
    """
    host = VirtualHost()
    host.run("mkdir -p /tmp/t/sub")
    host.run("echo hello > /tmp/t/a.txt")
    host.run("echo world > /tmp/t/sub/b.txt")

    assert host.run("tar czf /tmp/x.tgz /tmp/t") == ""
    listing = host.run("tar tzf /tmp/x.tgz").splitlines()
    assert "tmp/t/a.txt" in listing
    assert "tmp/t/sub/b.txt" in listing

    host.run("mkdir -p /tmp/rx")
    assert host.run("cd /tmp/rx && tar xzf /tmp/x.tgz") == ""
    assert host.run("cat /tmp/rx/tmp/t/a.txt") == "hello\n"
    assert host.run("cat /tmp/rx/tmp/t/sub/b.txt") == "world\n"
    # the archive's SIZE depends on its contents
    host.run("mkdir /tmp/empty")
    host.run("tar czf /tmp/e.tgz /tmp/empty")
    assert int(host.run("wc -c /tmp/e.tgz").split()[0]) < \
        int(host.run("wc -c /tmp/x.tgz").split()[0])
    # and a member that does not exist is an error, not a smaller archive
    assert "No such file" in host.run("tar czf /tmp/z.tgz /tmp/nope")


def test_proc_cpuinfo_has_one_block_per_cpu() -> None:
    """`nproc` said 2 and `lscpu` said "CPU(s): 2" while `/proc/cpuinfo` had ONE block.

    The kernel contradicting the tools that read it, and `grep -c ^processor
    /proc/cpuinfo` is a first-minute enumeration command.
    """
    host = VirtualHost()
    blocks = [line for line in host.run("cat /proc/cpuinfo").splitlines()
              if line.startswith("processor")]
    assert len(blocks) == int(host.run("nproc").strip())
    assert host.run("grep -c ^processor /proc/cpuinfo").strip() == host.run("nproc").strip()
    assert "CPU(s):                  2" in host.run("lscpu")


def test_uniq_honours_its_flags_and_its_file_operand() -> None:
    """`uniq -c` printed no counts, `-d`/`-u` did nothing, and `uniq FILE` printed nothing.

    The file form — how uniq is normally used — read only stdin, so a one-line file
    looked empty. The flags were parsed and discarded, which is the
    accepted-and-ignored class.
    """
    host = VirtualHost()
    assert host.run("printf 'a\\na\\nb\\n' | uniq -c") == "      2 a\n      1 b"
    assert host.run("printf 'a\\na\\nb\\n' | uniq -d") == "a"
    assert host.run("printf 'a\\na\\nb\\n' | uniq -u") == "b"
    assert host.run("uniq /etc/hostname").strip() == "web-01"


def test_sed_substitutes_and_deletes() -> None:
    """`echo abc | sed 's/b/X/'` printed `abc` — the filter returned its input.

    A no-op substitution is not a recognisable refusal: it looks like the text really did
    not match, which is a wrong ANSWER. `s///`, `s///g` and `Nd` are the three forms that
    cover almost every real invocation.
    """
    host = VirtualHost()
    assert host.run("echo abc | sed 's/b/X/'") == "aXc"
    assert host.run("echo abab | sed 's/a/X/g'") == "XbXb"
    assert host.run("printf 'a\\nb\\n' | sed 1d") == "b"
    assert host.run("sed 's/root/ROOT/' /etc/passwd").splitlines()[0].startswith("ROOT:")
    # the pre-existing form must keep working
    assert host.run("printf 'a\\nb\\n' | sed -n 2p") == "b"


def test_awk_prints_fields_and_accumulates() -> None:
    """`awk '{print $2}'` echoed the whole line; `awk -F: '{print $1}'` printed the file.

    It returned its input whenever the program contained "print". Field selection and
    END-block accumulation are the two things awk is used for on a host you have just
    landed on, and both were answered wrongly rather than not at all.
    """
    host = VirtualHost()
    assert host.run("echo 'a b c' | awk '{print $2}'") == "b"
    assert host.run("echo 'a b c' | awk '{print $1, $3}'") == "a c"
    assert host.run("printf '1\\n2\\n3\\n' | awk '{s+=$1} END {print s}'") == "6"
    assert host.run("awk -F: '{print $1}' /etc/passwd").splitlines()[0] == "root"
    assert host.run("awk -F: '{print $3}' /etc/passwd").splitlines()[0] == "0"
    # a condition with no action block defaults to `{print}`
    assert host.run("printf 'a\\nb\\nc\\n' | awk 'NR==2'") == "b"
    assert host.run("printf 'a\\nb\\nc\\n' | awk 'NR>=2'") == "b\nc"
    assert host.run("printf 'x y\\nx z\\n' | awk '$1==\"x\" {print $2}'") == "y\nz"


def test_df_and_free_honour_their_unit_flags() -> None:
    """`df -h`, `-k`, `-m`, `-i` and `free -h`, `-m`, `-g` all returned the SAME table.

    A flag that does not change the answer is decoration. `free` also defaulted to human
    units where GNU defaults to kilobytes, so a script reading column two got "7.8Gi".
    """
    host = VirtualHost()
    human = host.run("df -h")
    kilo = host.run("df -k")
    mega = host.run("df -m")
    assert human != kilo and kilo != mega
    assert "1K-blocks" in kilo and "1M-blocks" in mega
    assert "39G" in human                     # df writes `39G`, not `39.0Gi`
    assert "Gi" not in human
    assert "Inodes" in host.run("df -i")
    # df -h / is still the single root row
    assert len(host.run("df -h /").splitlines()) == 2

    default_free = host.run("free").splitlines()[1].split()[1]
    assert default_free.isdigit(), default_free
    assert int(default_free) == int(host.run("grep MemTotal /proc/meminfo").split()[1])
    assert host.run("free -m").splitlines()[1].split()[1].isdigit()
    assert "Gi" in host.run("free -h")


def test_ls_R_descends_into_subdirectories() -> None:
    """`ls -R /tmp/r` printed only the top level — the flag changed nothing."""
    host = VirtualHost()
    host.run("mkdir -p /tmp/r/a/b")
    host.run("touch /tmp/r/top /tmp/r/a/mid /tmp/r/a/b/deep")
    output = host.run("ls -R /tmp/r")
    for name in ("top", "mid", "deep"):
        assert name in output, name
    assert "/tmp/r/a/b:" in output


def test_every_process_ps_names_has_a_binary() -> None:
    """`ps aux` listed PID 1 as `/sbin/init` while `stat /sbin/init` denied it.

    The process table and the filesystem are two views of one host; a process running a
    binary that does not exist is an impossible state, and `/sbin/init` is PID 1.
    """
    host = VirtualHost()
    for line in host.run("ps aux").splitlines()[1:]:
        fields = line.split()
        if len(fields) < 11:
            continue
        command = fields[10]
        # `ps` prints kernel threads as `[kworker/0:1]` and multi-threaded daemons as
        # `sshd: root@pts/0`; only a real path names a binary on disk.
        if command.startswith("[") or ":" in command or command.startswith("-"):
            continue
        path = command if command.startswith("/") else f"/usr/sbin/{command}"
        assert "No such" not in host.run(f"stat {path}"), (command, path)
    assert "No such" not in host.run("stat /sbin/init")
