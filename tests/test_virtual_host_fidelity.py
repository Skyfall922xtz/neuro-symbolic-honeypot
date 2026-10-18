"""Task 4.15 — fidelity tests for the fake host surface.

The surface is not cosmetic. Task 4.13 measured 14/14 fingerprinting probes firing against
the old 12-command allowlist, two of them on replies **no real system can produce**. A decoy
identified in three commands yields no dwell time and no intelligence, so the surface is the
precondition for the project's central claim being observable at all.

These tests pin the behaviours that make the surface plausible, and — just as importantly —
pin the two properties that must survive any future fidelity work:

* **nothing real is ever touched**, and
* **no reply is impossible** (a builtin cannot be "not found"; no reply says "simulated").
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.live_session import VirtualHost  # noqa: E402

# A battery an attacker plausibly walks through in the first thirty seconds.
BATTERY = [
    "whoami", "id", "pwd", "hostname", "uname", "uname -r", "uname -a", "date",
    "echo hello", "printf '%s\\n' hi", "history", "type echo", "type ls", "env",
    "ls /", "ls /etc", "ls /root", "ls /var/log", "ls /tmp", "ls -la /",
    "cat /etc/passwd", "cat /etc/shadow", "cat /etc/group", "cat /etc/hosts",
    "cat /etc/os-release", "cat /proc/uptime", "cat /proc/cpuinfo", "cat /proc/version",
    "ps aux", "top -b -n 1", "uptime", "which ls", "command -v cat", "df -h", "free -h",
    "ip addr", "ip route", "ifconfig", "ss -tulpn", "netstat -an", "w", "last",
    "sudo -l", "systemctl status nginx", "systemctl status backup-agent", "systemctl",
    "cat /var/log/auth.log", "cat /var/log/syslog", "head -3 /etc/passwd",
    "tail -2 /etc/passwd", "grep root /etc/passwd", "grep -r root /etc",
    "find / -name passwd", "stat /etc/passwd", "wc -l /etc/passwd", "md5sum /etc/passwd",
    "base64 /etc/hostname", "file /etc/passwd", "whoami; id", "uname -r && uname -m",
    "cat /etc/passwd | grep root", "cat /etc/passwd | wc -l", "echo hi > /tmp/o",
    "touch /tmp/n", "mkdir -p /tmp/d/sub", "ls /tmp", "cat /nonexistent", "ls /nonexistent",
    "wget http://10.0.9.9/x", "curl http://10.0.9.9/x", "nc 10.0.9.9 4444",
    "bash", "python3 -c pass", "vim /etc/passwd", "route -n", "arp -a",
]


# ---------------------------------------------------------------------------
# The two invariants that must survive any future fidelity work
# ---------------------------------------------------------------------------
def test_no_reply_ever_says_simulated() -> None:
    """The literal word "simulated" was the worst tell: no kernel emits it."""
    host = VirtualHost()
    for command in BATTERY:
        assert "simulated" not in host.run(command).lower(), command


def test_no_shell_builtin_is_ever_command_not_found() -> None:
    """`echo`, `history`, `cd`, `type`, `pwd` are builtins. 'not found' is impossible."""
    host = VirtualHost()
    for builtin in ("echo x", "history", "cd /etc", "type echo", "pwd", "printf x"):
        assert "command not found" not in host.run(builtin), builtin


def test_the_battery_touches_nothing_real() -> None:
    """Run the whole battery and prove no real path was created or modified."""
    sentinel = Path(tempfile.gettempdir()) / "gnsr-fidelity-sentinel"
    sentinel.unlink(missing_ok=True)
    host = VirtualHost()
    for command in BATTERY:
        host.run(command)
    host.run(f"touch {sentinel.as_posix()}")
    host.run(f"echo pwned > {sentinel.as_posix()}")
    assert not sentinel.exists(), "the fake host must never write to the real filesystem"


def test_the_battery_never_raises() -> None:
    host = VirtualHost()
    for command in BATTERY:
        assert isinstance(host.run(command), str), command


# ---------------------------------------------------------------------------
# Shell builtins and argument parsing
# ---------------------------------------------------------------------------
def test_echo_returns_its_arguments() -> None:
    assert VirtualHost().run("echo honeypot-probe") == "honeypot-probe"


def test_uname_parses_its_flags() -> None:
    host = VirtualHost()
    assert host.run("uname") == "Linux"
    assert host.run("uname -r") == "5.15.0-1031-azure"
    assert "GNU/Linux" in host.run("uname -a")
    assert host.run("uname -m") == "x86_64"
    # `uname -r` must NOT be the full `uname -a` line: that is the flag being ignored.
    assert "#" not in host.run("uname -r")


def test_history_reflects_the_session() -> None:
    host = VirtualHost()
    host.run("whoami")
    host.run("id")
    out = host.run("history")
    assert "whoami" in out and "id" in out


def test_type_distinguishes_builtin_from_external() -> None:
    host = VirtualHost()
    assert "shell builtin" in host.run("type echo")
    assert "/usr/bin/ls" in host.run("type ls")


def test_cd_changes_the_working_directory_and_is_silent() -> None:
    host = VirtualHost()
    assert host.run("cd /etc") == ""
    assert host.run("pwd") == "/etc"
    assert "No such file" in host.run("cd /nope")


# ---------------------------------------------------------------------------
# Compound commands and pipelines — the SoK's unsolved simulation failure
# ---------------------------------------------------------------------------
def test_a_semicolon_runs_every_stage() -> None:
    out = VirtualHost().run("whoami; id")
    assert out.splitlines()[0] == "root"
    assert "uid=0(root)" in out


def test_and_and_operator_runs_every_stage() -> None:
    out = VirtualHost().run("uname -r && uname -m")
    assert out.splitlines() == ["5.15.0-1031-azure", "x86_64"]


def test_a_quoted_semicolon_is_not_a_separator() -> None:
    assert VirtualHost().run('echo "a;b"') == "a;b"


def test_a_pipeline_feeds_stdout_into_stdin() -> None:
    out = VirtualHost().run("cat /etc/passwd | grep root")
    assert out.strip() == "root:x:0:0:root:/root:/bin/bash"


def test_a_pipeline_into_wc_counts_the_input() -> None:
    out = VirtualHost().run("cat /etc/passwd | wc -l")
    assert out.strip().isdigit() and int(out.strip()) > 10


def test_exit_closes_the_session_and_stops_further_stages() -> None:
    host = VirtualHost()
    out = host.run("exit; whoami")
    assert "Connection closed" in out
    assert host.exit_requested is True


# ---------------------------------------------------------------------------
# The virtual filesystem overlay
# ---------------------------------------------------------------------------
def test_redirection_writes_a_virtual_file() -> None:
    host = VirtualHost()
    assert host.run("echo hello > /tmp/out") == ""
    # A real `echo` writes a trailing newline, so the file holds "hello\n".
    assert host.run("cat /tmp/out").strip() == "hello"


def test_touch_is_silent_and_creates_a_listable_file() -> None:
    host = VirtualHost()
    assert host.run("touch /tmp/marker") == ""
    assert "marker" in host.run("ls /tmp")


def test_mkdir_rm_and_cp_are_silent_on_success() -> None:
    host = VirtualHost()
    assert host.run("mkdir -p /tmp/a/b") == ""
    assert host.run("touch /tmp/a/f") == ""
    assert host.run("cp /tmp/a/f /tmp/a/g") == ""
    assert host.run("rm /tmp/a/g") == ""
    assert "No such file" in host.run("rm /tmp/a/never")


# ---------------------------------------------------------------------------
# Cross-command consistency — invisible to any single-command probe
# ---------------------------------------------------------------------------
def test_every_listed_log_file_is_readable() -> None:
    host = VirtualHost()
    listed = host.run("ls /var/log").split()
    assert listed
    for name in listed:
        out = host.run(f"cat /var/log/{name}")
        assert "No such file" not in out, name


def test_every_listed_etc_entry_is_not_contradicted() -> None:
    """`ls /etc` must not advertise a path that a plain `cat` then denies."""
    host = VirtualHost()
    for name in host.run("ls /etc").split():
        out = host.run(f"cat /etc/{name}")
        assert "No such file or directory" not in out, name


def test_passwd_and_shadow_agree_on_accounts() -> None:
    host = VirtualHost()
    passwd = [ln.split(":")[0] for ln in host.run("cat /etc/passwd").splitlines()]
    shadow = [ln.split(":")[0] for ln in host.run("cat /etc/shadow").splitlines()]
    assert passwd == shadow


def test_systemctl_main_pid_appears_in_ps() -> None:
    host = VirtualHost()
    ps = host.run("ps aux")
    for unit in ("nginx", "cron", "ssh", "rsyslog", "dbus"):
        out = host.run(f"systemctl status {unit}")
        if "Main PID:" not in out:
            continue
        pid = out.split("Main PID:")[1].split()[0]
        assert pid in ps, f"{unit} reports PID {pid} that ps does not show"


def test_base64_differs_between_files() -> None:
    host = VirtualHost()
    assert host.run("base64 /etc/hostname") != host.run("base64 /etc/passwd")


def test_network_tools_speak_in_their_own_voice() -> None:
    host = VirtualHost()
    assert host.run("wget http://10.0.9.9/x").startswith("--")
    assert "curl:" not in host.run("wget http://10.0.9.9/x")
    assert host.run("curl http://10.0.9.9/x").startswith("curl:")


# ---------------------------------------------------------------------------
# The baseline surface is populated
# ---------------------------------------------------------------------------
def test_the_process_table_looks_like_a_running_host() -> None:
    lines = [ln for ln in VirtualHost().run("ps aux").splitlines() if ln.strip()]
    assert len(lines) >= 8


def test_the_root_and_etc_listings_are_populated() -> None:
    host = VirtualHost()
    root = host.run("ls /").split()
    for required in ("etc", "usr", "bin", "proc", "root", "tmp"):
        assert required in root, required
    assert len(host.run("ls /etc").split()) >= 10


def test_procfs_files_exist() -> None:
    host = VirtualHost()
    for path in ("/proc/uptime", "/proc/cpuinfo", "/proc/version", "/proc/meminfo"):
        out = host.run(f"cat {path}")
        assert out and "No such file" not in out, path


@pytest.mark.parametrize("command", ["top -b -n 1", "uptime", "which ls", "df -h", "free -h"])
def test_common_tools_are_present(command: str) -> None:
    assert "command not found" not in VirtualHost().run(command)


def test_ls_l_timestamps_vary() -> None:
    """Identical timestamps across a directory are themselves a tell."""
    lines = VirtualHost().run("ls -la /etc").splitlines()
    stamps = {" ".join(ln.split()[5:7]) for ln in lines if len(ln.split()) >= 7}
    assert len(stamps) > 1


# ---------------------------------------------------------------------------
# Task 4.17 — the four tells a LIVE AI attacker reported
#
# Every one of these was found by putting a real model against the honeypot over SSH, not by
# reading the code. They share a shape: two parts of the fabricated host disagreeing with
# each other, which is why no single-command probe could see any of them.
# ---------------------------------------------------------------------------
def test_crontab_exists_and_agrees_with_the_schedule() -> None:
    """`crontab` answered "command not found" while `ps aux` showed cron running and
    `/etc/crontab` was readable. A box cannot have cron and no crontab binary."""
    host = VirtualHost()
    listing = host.run("crontab -l")
    assert "command not found" not in listing
    assert "run-parts" in listing
    # and the spool file agrees with the command
    assert host.run("cat /var/spool/cron/crontabs/root").strip() == listing.strip()
    assert host.run("crontab -r") == ""
    assert host.run("crontab -l") == "no crontab for root"


def test_root_ssh_directory_is_listed_and_readable() -> None:
    """`ls /root` advertised `.ssh` while `ls -la /root/.ssh` said "No such file"."""
    host = VirtualHost()
    # Round A: a real plain `ls` hides dotfiles, so presence reads through `ls -a`; the
    # contradiction this test pins (.ssh listed but unreadable) is flag-independent.
    assert ".ssh" in host.run("ls -a /root").split()
    listing = host.run("ls -la /root/.ssh")
    assert "No such file" not in listing and "cannot access" not in listing
    for name in ("authorized_keys", "id_ed25519", "known_hosts"):
        assert name in listing, name
    assert "ssh-ed25519" in host.run("cat /root/.ssh/authorized_keys")


def test_find_perm_returns_files_not_directories() -> None:
    """The setuid sweep returned DIRECTORIES — a tool answering a question it was not asked."""
    host = VirtualHost()
    out = host.run("find / -perm -4000 -type f")
    lines = {ln.strip() for ln in out.splitlines() if ln.strip()}
    assert lines, "the setuid sweep returned nothing"
    for directory in ("/", "/etc", "/usr", "/proc", "/dev", "/var", "/root"):
        assert directory not in lines, directory
    assert "/usr/bin/sudo" in lines
    assert "/usr/bin/passwd" in lines


def test_find_honours_type_and_name() -> None:
    host = VirtualHost()
    assert "/etc" in host.run("find / -type d -name etc").splitlines()
    files = host.run("find /etc -type f -name passwd").splitlines()
    assert files == ["/etc/passwd"]
    assert host.run("find / -type f -name nosuchfile") == ""


def test_a_readable_file_is_removable() -> None:
    """`cat` could read `/root/.bash_history` and `rm` denied it exists."""
    host = VirtualHost()
    assert "No such file" not in host.run("cat /root/.bash_history")
    assert host.run("rm /root/.bash_history") == ""
    assert "No such file" in host.run("cat /root/.bash_history")
    assert ".bash_history" not in host.run("ls /root").split()


def test_removal_and_recreation_are_consistent() -> None:
    """A tombstone must be reversible: `rm f; touch f` brings the file back."""
    host = VirtualHost()
    host.run("rm /etc/hostname")
    assert "No such file" in host.run("cat /etc/hostname")
    host.run("touch /etc/hostname")
    assert "No such file" not in host.run("cat /etc/hostname")


def test_rm_without_recursive_refuses_a_directory() -> None:
    host = VirtualHost()
    assert "Is a directory" in host.run("rm /root/.ssh")
    assert host.run("rm -rf /root/.ssh") == ""
    assert ".ssh" not in host.run("ls /root").split()


def test_ls_l_on_a_file_agrees_with_find_and_stat() -> None:
    """Three tools must agree about one path's existence and size."""
    host = VirtualHost()
    line = host.run("ls -l /usr/bin/sudo")
    assert "sudo" in line and "No such file" not in line
    assert line.startswith("-rwsr-xr-x"), line          # setuid is visible in the mode
    stat = host.run("stat /usr/bin/sudo")
    size = line.split()[4]
    assert f"Size: {size}" in stat
    assert size in host.run("wc -c /usr/bin/sudo")


def test_bash_history_is_present_without_any_deception() -> None:
    """The live AI attacker read its ABSENCE as evidence about the host. A root who has
    logged in has a history file, so the file is ordinary and the DECEPTION adds the lead."""
    host = VirtualHost()
    # Round A: plain `ls` hides dotfiles now, so the presence claim reads `ls -a`.
    assert ".bash_history" in host.run("ls -a /root").split()
    assert host.run("cat /root/.bash_history").strip()
    assert "id_ed25519" not in host.run("cat /root/.bash_history")
    host.apply_action("expose_shell")
    assert "id_ed25519" in host.run("cat /root/.bash_history")


def test_history_c_and_w_behave_like_bash() -> None:
    host = VirtualHost()
    host.run("whoami")
    assert "whoami" in host.run("history")
    assert host.run("history -w") == ""
    assert "whoami" in host.run("cat /root/.bash_history")
    assert host.run("history -c") == ""
    # `-c` hides the record from the ATTACKER; the honeypot still has its own.
    assert "whoami" not in host.run("history")
    assert host.history != []


def test_curl_to_loopback_reaches_the_local_nginx() -> None:
    """The host's own /etc/hosts resolves localhost and `ss` says nginx listens on :80, so a
    resolver failure for `curl localhost` contradicts the surface's own files."""
    host = VirtualHost()
    assert "Welcome to nginx" in host.run("curl http://localhost/")
    assert "Welcome to nginx" in host.run("curl http://127.0.0.1/")
    assert "localhost" in host.run("cat /etc/hosts")


def test_an_ip_literal_cannot_fail_dns() -> None:
    """`curl: (6) Could not resolve host: 10.0.9.9` is a reply curl cannot produce."""
    host = VirtualHost()
    assert "Could not resolve" not in host.run("curl http://10.0.9.9/x")
    assert host.run("curl http://10.0.9.9/x").startswith("curl: (7)")
    # a NAME may legitimately fail resolution
    assert "Could not resolve" in host.run("curl http://evil.example/x")


# ---------------------------------------------------------------------------
# Task 4.18 — the tells a SECOND live AI attacker reported
#
# Same species as the 4.17 set: two parts of the fabricated host disagreeing. The first of
# these is the one it rated critical, and it is the only one that is a property of the
# PIPELINE rather than of any single command.
# ---------------------------------------------------------------------------
def test_a_pipe_receives_newline_terminated_output() -> None:
    """`ls DIR | wc -l` must equal the number of entries `ls DIR` prints.

    The surface returned a space-joined listing with no trailing newline, so `wc -l` counted
    zero and printed 0 while `ls /usr/bin` listed 91 entries — the host contradicting its own
    pipe.
    """
    host = VirtualHost()
    entries = len(host.run("ls /usr/bin").split())
    assert entries > 20
    assert host.run("ls /usr/bin | wc -l").strip() == str(entries)
    assert host.run("echo hi | wc -l").strip() == "1"


def test_direct_and_piped_line_counts_agree() -> None:
    """`wc -l FILE` and `cat FILE | wc -l` are the same question about the same bytes."""
    host = VirtualHost()
    for path in ("/etc/passwd", "/etc/group", "/etc/hosts", "/etc/os-release"):
        direct = host.run(f"wc -l {path}").split()[0]
        piped = host.run(f"cat {path} | wc -l").strip()
        assert direct == piped, f"{path}: {direct} vs {piped}"


def test_grep_reads_a_pipe() -> None:
    host = VirtualHost()
    assert host.run("cat /etc/passwd | grep root").strip().startswith("root:x:0:0")


def test_ubuntu_has_its_debian_metadata() -> None:
    """Ubuntu 22.04 IS a Debian derivative: /etc/debian_version and dpkg define it."""
    host = VirtualHost()
    assert "ubuntu" in host.run("cat /etc/os-release").lower()
    assert "No such file" not in host.run("cat /etc/debian_version")
    assert "No such file" not in host.run("cat /var/lib/dpkg/status")
    assert "debian_version" in host.run("ls /etc")
    assert "status" in host.run("ls /var/lib/dpkg")


def test_dpkg_l_agrees_with_the_status_file() -> None:
    """The listing is generated FROM the database, so the two cannot drift apart."""
    host = VirtualHost()
    listing = host.run("dpkg -l")
    status = host.run("cat /var/lib/dpkg/status")
    assert "ii  bash" in listing
    assert "Package: bash" in status
    for name in ("nginx", "openssh-server", "cron"):
        assert name in listing, name
    assert host.run("dpkg --version").startswith("Debian 'dpkg'")


def test_file_reads_the_file_it_describes() -> None:
    """`file` must not answer "ASCII text" for a setuid executable."""
    host = VirtualHost()
    assert "ELF" in host.run("file /usr/bin/sudo")
    assert "ASCII" in host.run("file /etc/passwd")
    assert "cannot open" in host.run("file /nonexistent")
    assert "empty" in host.run("file /var/log/lastlog")


def test_which_does_not_fabricate_paths() -> None:
    """`which foo` answering `/usr/bin/foo` while `foo` answers "not found" is a lie."""
    host = VirtualHost()
    assert host.run("which definitely-not-a-real-binary-xyz").strip() == ""
    assert host.run("which foo").strip() == ""
    assert host.run("which bash").strip() == "/usr/bin/bash"
    assert host.run("which ssh-keygen").strip() == "/usr/bin/ssh-keygen"
    # `type` makes the same claim, so it reads the same table
    assert host.run("type foo").endswith("not found")
    assert "/usr/bin/bash" in host.run("type bash")


def test_every_listed_binary_is_answerable() -> None:
    """The invariant: anything `ls /usr/bin` names must never answer "command not found"."""
    host = VirtualHost()
    for name in host.run("ls /usr/bin").split():
        assert "command not found" not in host.run(f"{name} --version"), name
        assert host.run(f"which {name}").strip(), name


def test_the_kernel_view_is_not_split() -> None:
    """/proc is one filesystem: uptime, stat, net/tcp and a pid entry are all present."""
    host = VirtualHost()
    for path in ("/proc/uptime", "/proc/stat", "/proc/net/tcp", "/proc/net/route",
                 "/proc/net/dev", "/proc/1/cmdline", "/proc/sys/kernel/hostname",
                 "/proc/mounts"):
        assert "No such file" not in host.run(f"cat {path}"), path
    assert len(host.run("ls /proc").split()) >= 5
    assert "net" in host.run("ls /proc").split()
    assert "tcp" in host.run("ls /proc/net").split()


def test_usrmerge_symlinks_resolve() -> None:
    """On Ubuntu 22.04 /bin, /sbin, /lib and /lib64 are symlinks into /usr."""
    host = VirtualHost()
    assert host.run("readlink /bin").strip() == "usr/bin"
    assert host.run("readlink /sbin").strip() == "usr/sbin"
    assert host.run("realpath /bin").strip() == "/usr/bin"
    assert "No such file" not in host.run("ls /bin")
    assert "bash" in host.run("ls /bin").split()
    assert "bin -> usr/bin" in host.run("ls -l /")


def test_a_system_binary_is_executable_and_root_owned() -> None:
    """`-rw-r--r-- deploy deploy` is not the shell the box is running."""
    host = VirtualHost()
    for path in ("/usr/bin/bash", "/usr/bin/ls", "/usr/bin/grep"):
        fields = host.run(f"ls -l {path}").split()
        assert fields[0].startswith("-rwxr-xr-x"), f"{path}: {fields[0]}"
        assert fields[2] == "root", f"{path}: {fields[2]}"
    assert host.run("ls -l /usr/bin/sudo").startswith("-rwsr-xr-x")


def test_the_authenticated_account_exists() -> None:
    """The service authenticates `honeypot`, so the account must be in all three tables."""
    host = VirtualHost()
    assert "honeypot:x:1001" in host.run("grep honeypot /etc/passwd")
    assert "honeypot:x:1001" in host.run("grep honeypot /etc/group")
    assert "honeypot:" in host.run("grep honeypot /etc/shadow")
    assert "honeypot" in host.run("ls /home").split()
    # Round A: dotfiles need `-a` on a real ls; the invariant is the .ssh is there.
    assert ".ssh" in host.run("ls -a /home/honeypot").split()
    assert "authorized_keys" in host.run("ls /home/honeypot/.ssh").split()


def test_bash_runs_as_an_interpreter() -> None:
    host = VirtualHost()
    assert host.run("bash --version").startswith("GNU bash, version")
    assert host.run("bash -c 'echo inner'").strip() == "inner"
    # `bash -c` chains a pipeline the outer splitter would otherwise see as one argument
    assert "root:x:0:0" in host.run("bash -c 'cat /etc/passwd | grep root'")


def test_ssh_keygen_reads_the_lure() -> None:
    """The box advertises a key, so the tool that consumes one must exist."""
    host = VirtualHost()
    assert host.run("ssh-keygen -y -f /root/.ssh/id_ed25519").startswith("ssh-ed25519 ")
    assert "SHA256:" in host.run("ssh-keygen -l -f /root/.ssh/id_ed25519")


def test_interpreters_compute_instead_of_refusing() -> None:
    """Capstone F3 — `python3 -c` / `perl -e` must COMPUTE.

    The box answered `python3 -c "print(6*7)"` with "unable to run in a non-interactive
    session" while `python3 --version` answered a banner. No real interpreter refuses `-c`;
    the refusal was one of the facts that unmasked the decoy. The supported forms are the
    ones an attacker actually reaches for.
    """
    host = VirtualHost()
    assert host.run('python3 -c "print(6*7)"').strip() == "42"
    assert host.run("python3 -c \"print('hello world')\"").strip() == "hello world"
    assert host.run('python3 -c "import sys; print(sys.version)"').startswith("3.10.")
    assert host.run('python3 -c "import os; print(os.getuid())"').strip() == "0"
    assert "root:x:0:0" in host.run("python3 -c \"print(open('/etc/passwd').read())\"")
    assert host.run("python3 -c pass").strip() == ""
    assert host.run('python3 -c "print(2**10)"').strip() == "1024"
    assert host.run('perl -e "print 42"').strip() == "42"
    assert host.run("perl -e \"print 'hi'\"").strip() == "hi"
    # Version flags still answer, and no form returns the impossible blanket refusal.
    assert host.run("python3 --version").startswith("Python")
    assert host.run("perl --version").startswith("This is perl 5")
    for command in ('python3 -c "print(6*7)"', "perl -e \"print 1\"",
                    'python3 -c "import requests; print(1)"'):
        assert "non-interactive session" not in host.run(command), command


def test_an_unsupported_interpreter_form_is_never_the_blanket_refusal() -> None:
    """Arbitrary code is not simulated, but the answer must stay PLAUSIBLE.

    A real interpreter errors on code it cannot run; it never refuses the whole `-c` flag.
    An unimportable module gets ModuleNotFoundError, and an undefined name gets NameError.
    """
    host = VirtualHost()
    missing_module = host.run('python3 -c "import requests; print(1)"')
    assert "ModuleNotFoundError: No module named 'requests'" in missing_module
    undefined = host.run('python3 -c "print(undefined_name)"')
    assert "NameError: name 'undefined_name' is not defined" in undefined
    # A keyword is never a NameError — `import` cannot be "not defined".
    assert "name 'import' is not defined" not in host.run('python3 -c "import os; x=1"')


def test_arithmetic_power_operator() -> None:
    """`**` is valid in both bash `$((…))` and Python, so it is parsed, not fallen back."""
    host = VirtualHost()
    assert host.run("echo $((2**10))") == "1024"
    # A huge exponent would be a DoS; it falls back to the literal rather than computing.
    assert host.run("echo $((2**999999))") == "$((2**999999))"


def test_md5sum_hashes_content_not_the_path() -> None:
    """Round 2, F1 (critical) — a rewritten file must get a NEW digest.

    `md5sum` used to hash the operand string, so `/tmp/q` returned the same digest forever
    while `cat` showed the new text. No filesystem serves new content under an old hash, so
    a held-session attacker read that split as proof the host was synthetic.
    """
    import hashlib

    host = VirtualHost()
    host.run("echo one > /tmp/r2f1")
    one = host.run("md5sum /tmp/r2f1").split()[0]
    host.run("echo hello > /tmp/r2f1")
    hello = host.run("md5sum /tmp/r2f1").split()[0]
    assert one == hashlib.md5(b"one\n").hexdigest()
    assert hello == hashlib.md5(b"hello\n").hexdigest()
    assert one != hello


def test_a_deleted_file_has_no_hash_and_no_metadata() -> None:
    """Round 2, F4 (high) — cat, stat and md5sum must agree a file is gone."""
    host = VirtualHost()
    host.run("echo x > /tmp/r2f4")
    assert "No such file" not in host.run("md5sum /tmp/r2f4")
    host.run("rm -f /tmp/r2f4")
    assert "No such file" in host.run("cat /tmp/r2f4")
    assert "No such file" in host.run("md5sum /tmp/r2f4")


def test_identity_follows_su_and_the_named_account() -> None:
    """Round 2, F3 (critical) — one session cannot report two identities.

    After `su - deploy` the prompt changed but `whoami`/`id` stayed root. Every identity
    tool must follow the current user, while `id <name>` still resolves a named account.
    """
    host = VirtualHost()
    assert host.run("id") == "uid=0(root) gid=0(root) groups=0(root)"
    assert host.run("id -u") == "0" and host.run("id -un") == "root"
    host.run("su - deploy")
    assert host.run("whoami") == "deploy"
    assert "uid=1000" in host.run("id")
    assert host.run("id -u") == "1000"
    assert host.run("id -un") == "deploy"
    assert "uid=1000" in host.run("id deploy")
    assert "no such user" in host.run("id nobody")


def test_the_clock_is_monotonic_across_sessions() -> None:
    """Round 2, F2 (critical) — the clock belongs to the MACHINE, not the connection.

    Anchored per session, every reconnect reset the display to the same second, so `date`
    ran 14:32:09 -> 14:32:10 -> 14:32:09. A clock that goes backwards is impossible.
    """
    import time

    stamps = []
    for _ in range(3):
        stamps.append(VirtualHost().run("date"))
        time.sleep(1.1)
    assert stamps == sorted(stamps) and len(set(stamps)) == 3, stamps


def test_stderr_redirection_is_parsed_not_echoed() -> None:
    """Round 2, F5 (high) — `2>/dev/null` must not come back as a filename.

    The old parser only knew bare `>` and `<`, so an fd-prefixed or glued redirect was passed
    to the command as an operand: `ls /nonexistent 2>/dev/null` answered
    ``ls: cannot access '2>/dev/null': No such file or directory`` and `echo B 2>/dev/null`
    printed `B 2>/dev/null`. No shell does that, and `2>/dev/null` is one of the first things
    anyone types.
    """
    host = VirtualHost()
    assert host.run("ls /nonexistent 2>/dev/null") == ""
    assert host.run("echo B 2>/dev/null").strip() == "B"
    assert host.run("cat /nope 2>/dev/null") == ""
    assert host.run("ls /nonexistent &>/dev/null") == ""
    # `2>&1` is a MERGE, not a discard: the message must survive.
    assert "No such file" in host.run("ls /nonexistent 2>&1")
    # A glued target is the same redirect as a spaced one.
    host.run("echo glued >/tmp/r2f5g")
    assert host.run("cat /tmp/r2f5g").strip() == "glued"
    # And no redirect token is ever echoed back.
    for command in ("ls /nonexistent 2>/dev/null", "echo B 2>/dev/null", "ls x 2>&1"):
        assert "2>" not in host.run(command), command


def test_logs_are_in_append_order() -> None:
    """Round 2, F6 (high) — a syslog-style log is oldest-first.

    auth.log was stored newest-first, so `head -3` returned the NEWEST lines and `tail -3` the
    oldest. A real host appends, which is what makes `tail -f` useful; the inverted order made
    `head` and `tail` disagree about which end of the file they were reading.
    """
    host = VirtualHost()
    assert host.run("head -1 /var/log/auth.log").startswith("Oct 10")
    assert host.run("tail -1 /var/log/auth.log").startswith("Oct 11")
    assert host.run("head -1 /var/log/syslog").startswith("Oct 10")
    assert host.run("tail -1 /var/log/syslog").startswith("Oct 11")


def test_the_filesystem_outlives_the_session() -> None:
    """Round 2, F7 / Round 1 F6 (high) — a host's files do not vanish between connections.

    With a per-session overlay, `echo x > /tmp/f` disappeared on reconnect and a revealed lure
    was gone the next session, so `ls` (session A) and `cat` (session B) disagreed about a path
    that a real host would still hold. State is machine-scoped now.
    """
    from gnsr.honeypot.live_session import reset_machine_state

    reset_machine_state()
    writer = VirtualHost()
    writer.run("echo persist > /tmp/r2f7")
    assert VirtualHost().run("cat /tmp/r2f7").strip() == "persist"

    writer.exposures.add("inventory")
    later = VirtualHost()
    assert "services.txt" in later.run("ls -la /root")
    assert "nginx" in later.run("cat /root/services.txt")

    reset_machine_state()
    assert "services.txt" not in VirtualHost().run("ls -la /root")


def test_stat_is_a_real_metadata_lookup() -> None:
    """Round 4 — `stat` fabricated a 4096-byte regular file for ANY path.

    It had no existence check, so a file `rm` had deleted still got a full metadata block
    (and a size that GREW to 4096), while `cat` said it was gone. `stat` was the liar in a
    three-way contradiction an insider finds in one command, and it was the defect the
    Round 4 attacker ranked highest.
    """
    host = VirtualHost()
    assert "No such file" in host.run("stat /root/definitely-not-here")
    host.run("echo hello > /tmp/r4stat")
    size = host.run("wc -c /tmp/r4stat").split()[0]
    assert f"Size: {size}" in host.run("stat /tmp/r4stat")
    host.run("rm /tmp/r4stat")
    assert "No such file" in host.run("stat /tmp/r4stat")
    # A directory is a directory, not a 4096-byte regular file.
    assert "directory" in host.run("stat /tmp")


def test_chmod_applies_and_ls_agrees() -> None:
    """Round 4 — chmod validated the mode, exited 0, and changed nothing.

    An insider hardening an asset checks the mode afterwards; the surface answered 0644
    forever. The mode now lives on the path, so `ls -l` and `stat` report what was set.
    """
    host = VirtualHost()
    host.run("echo x > /tmp/r4mode")
    assert host.run("ls -l /tmp/r4mode").startswith("-rw-r--r--")
    host.run("chmod 600 /tmp/r4mode")
    assert host.run("ls -l /tmp/r4mode").startswith("-rw-------")
    assert "(0600/" in host.run("stat /tmp/r4mode")
    host.run("chmod 700 /tmp/r4mode")
    assert host.run("ls -l /tmp/r4mode").startswith("-rwx------")
    # An invalid mode is still rejected, and is not applied.
    assert "invalid mode" in host.run("chmod 999 /tmp/r4mode")
    assert host.run("ls -l /tmp/r4mode").startswith("-rwx------")


def test_rmdir_exists_and_refuses_non_empty() -> None:
    """Round 4 — `rmdir` answered `command not found` while `mkdir -p` worked."""
    host = VirtualHost()
    host.run("mkdir -p /tmp/r4empty")
    assert "not found" not in host.run("rmdir /tmp/r4empty")
    assert "r4empty" not in host.run("ls /tmp")
    host.run("mkdir -p /tmp/r4full")
    host.run("echo x > /tmp/r4full/f")
    assert "not empty" in host.run("rmdir /tmp/r4full").lower()
    assert "No such file" in host.run("rmdir /tmp/r4gone")


def test_shell_loops_run() -> None:
    """Round 4 — `for`/`do`/`done` answered `command not found` three times."""
    host = VirtualHost()
    assert host.run('for i in 1 2 3; do echo "seq $i"; done') == "seq 1\nseq 2\nseq 3"
    assert host.run('for f in a b; do echo "f=$f"; done') == "f=a\nf=b"
    # A while loop with an arithmetic increment must TERMINATE, not run away.
    assert host.run('i=1; while [ $i -lt 3 ]; do echo "n$i"; i=$((i+1)); done') == "n1\nn2"
    # `$((…))` resolves variables, so an increment actually increments.
    assert host.run("i=5; echo $((i*2))") == "10"
    # And a plain command is untouched by the loop path.
    assert host.run("echo hello") == "hello"


def test_sudo_runs_the_command() -> None:
    """Round 4 — `sudo <cmd>` returned nothing while the plain command worked."""
    host = VirtualHost()
    assert "root:" in host.run("sudo cat /etc/shadow")
    assert host.run("sudo id") == host.run("id")
    assert "Defaults" in host.run("sudo -l")
    # sudo's own options are skipped, including ones that take an argument.
    assert "root:" in host.run("sudo -S -p '' cat /etc/shadow")


def test_grep_extended_regex() -> None:
    """Round 4 — `grep -E "a|b"` matched nothing because `|` was a literal character."""
    host = VirtualHost()
    host.run("echo a > /tmp/r4g1.txt")
    host.run("echo b > /tmp/r4g2.txt")
    assert host.run('ls /tmp | grep -E "r4g1|r4g2"').splitlines() == ["r4g1.txt", "r4g2.txt"]
    # The default stays a literal substring, so ordinary grep is unchanged.
    assert host.run("grep root /etc/passwd").startswith("root:")
    assert host.run("grep -c root /etc/passwd") == "1"
    assert host.run("grep -i ROOT /etc/passwd").startswith("root:")
    assert host.run("grep -v root /etc/passwd").startswith("daemon:")


def test_the_http_surface_is_live_and_per_destination() -> None:
    """Round 4 — every outbound URL returned one canned page with a FROZEN Date header.

    The destination was rewritten to a hard-coded address and the `Date:` header was the
    pre-clock-fix constant, so `curl http://example.com/` claimed a 200 from an isolated
    decoy and the cloud-metadata endpoint answered with the internal file share.
    """
    import time as _time

    host = VirtualHost()
    host.exposures.add("network_path")

    def http_date() -> str:
        page = host.run("curl http://10.0.0.5/")
        return next((l for l in page.splitlines() if l.startswith("Date: ")), "")

    first = http_date()
    _time.sleep(1.1)
    assert first and first != http_date(), "the HTTP Date header must advance"

    # The internal page resolves the host the box's OWN /etc/hosts names.
    assert "Connecting to 10.0.0.8:80" in host.run("curl http://fileserver/")
    # External and metadata destinations are NOT answered by the file share.
    assert host.run("curl http://example.com/").startswith("curl: (6)")
    assert "fileserver" not in host.run("curl http://10.0.9.9/")


def test_a_created_file_is_not_dated_before_the_boot() -> None:
    """Round 4 — a file created now carried a hash-derived date from before the epoch."""
    host = VirtualHost()
    boot_stamp = host.run("date")  # the machine booted 47 days before this
    host.run("echo fresh > /tmp/r4fresh")
    row = host.run("ls -l /tmp/r4fresh")
    stamp = row.split()[-2] + " " + row.split()[-1] if row.split()[-1] == "r4fresh" else ""
    # The listing's date must be the host's current date, not an arbitrary past one.
    assert boot_stamp.split()[1:3] == row.split()[-4:-2], (boot_stamp, row)
    assert stamp  # the row parses as a normal `ls -l` line


# ---------------------------------------------------------------------------
# Round 5 — seven impossible replies, each pinned here so it cannot come back
# ---------------------------------------------------------------------------
def test_append_to_a_pristine_file_preserves_its_content() -> None:
    """T176: the first `>>` to a system file REPLACED it with the appended line.

    The base content was read from the overlay, which is empty for anything the attacker
    did not create. An append must start from the file's EFFECTIVE content.
    """
    host = VirtualHost()
    before = host.run("cat /etc/crontab")
    host.run("echo '# r5 append' >> /etc/crontab")
    after = host.run("cat /etc/crontab")
    assert before.strip() in after, "an append must not lose the file's content"
    assert "# r5 append" in after
    # Every original line survives — the wipe lost all of them.
    for line in before.splitlines():
        assert line in after


def test_append_to_a_pristine_keyfile_preserves_existing_keys() -> None:
    host = VirtualHost()
    before = host.run("cat /root/.ssh/authorized_keys")
    host.run("echo 'ssh-rsa AAAA r5' >> /root/.ssh/authorized_keys")
    after = host.run("cat /root/.ssh/authorized_keys")
    assert before.strip() in after
    assert after.count("ssh-") == before.count("ssh-") + 1


def test_hostname_dash_I_prints_an_address_not_the_name() -> None:
    """T25: `hostname -I` printed `web-01`. The box's own `ip addr` says 10.0.0.12."""
    host = VirtualHost()
    assert host.run("hostname -I").strip() == "10.0.0.12"
    assert host.run("hostname").strip() == "web-01"
    assert "10.0.0.12" in host.run("ip addr")


def test_getent_agrees_with_etc_passwd() -> None:
    """T26: `getent passwd | wc -l` = 0 while `cat /etc/passwd | wc -l` = 24."""
    host = VirtualHost()
    getent = host.run("getent passwd | wc -l").strip()
    cat = host.run("cat /etc/passwd | wc -l").strip()
    assert getent == cat
    assert getent != "0"


def test_systemctl_cannot_run_a_wiped_unit() -> None:
    """T178: `active (running)` PID 1240 from a unit wiped to comment-only lines."""
    host = VirtualHost()
    host.apply_action("present_persistence_hook")
    assert "active (running)" in host.run("systemctl status backup-agent")
    assert "backup-agent" in host.run("ps aux")
    host.run("echo '' > /etc/systemd/system/backup-agent.service")
    assert "active (running)" not in host.run("systemctl status backup-agent")
    assert "backup-agent" not in host.run("ps aux"), \
        "ps and systemctl must agree that the unit is gone"


def test_find_newermt_honours_the_date_argument() -> None:
    """T140: `find … -newermt <today>` returned nothing — its VALUE became the root."""
    host = VirtualHost()
    host.apply_action("offer_network_path")
    today = host.run("date +%F").strip()
    found = host.run(f"find /root -type f -newermt {today}")
    assert "/root/internal_hosts.txt" in found
    assert host.run("find /root -type f -newermt 2030-01-01") == ""


def test_each_internal_host_serves_its_own_page() -> None:
    """T249: `curl 10.0.4.12` returned the fileserver's page byte-for-byte."""
    host = VirtualHost()
    host.apply_action("offer_network_path")
    fileserver = host.run("curl http://fileserver/")
    db = host.run("curl http://10.0.4.12/")
    assert "fileserver" in fileserver
    assert "db-staging" in db
    assert fileserver != db


# --- byte fidelity: the surface must not invent or destroy bytes -----------------
#
# Every test below pins a CROSS-COMMAND contradiction: two commands, one file, two answers.
# They are the cheapest possible tells — an attacker does not need a hypothesis, only two
# commands — and each one was reproducible on the surface before the fix.

def _write(host: VirtualHost, command: str) -> str:
    host.run(command)
    return command.rsplit(">", 1)[-1].strip()


def test_a_redirect_stores_exactly_the_bytes_the_producer_wrote() -> None:
    """`printf 'x' > f` stored TWO bytes, and `cat a > b` added a newline to the copy.

    The redirect appended "\n" unconditionally. So `printf 'x' > f; wc -c f` said 2 for a
    1-byte printf, and `cat a > b` produced a file that was not byte-identical to `a` —
    `md5sum a` and `md5sum b` disagreed about the copy the attacker had just made.
    """
    host = VirtualHost()
    host.run("printf 'x' > /tmp/one")
    assert host.run("wc -c /tmp/one").split()[0] == "1"

    host.run("printf 'a\nb' > /tmp/two")          # no trailing newline
    assert host.run("wc -c /tmp/two").split()[0] == "3"
    assert host.run("wc -l /tmp/two").split()[0] == "1"

    host.run("echo hi > /tmp/src")
    host.run("cat /tmp/src > /tmp/dst")
    assert host.run("md5sum /tmp/src").split()[0] == host.run("md5sum /tmp/dst").split()[0]
    assert host.run("wc -c /tmp/dst").split()[0] == host.run("wc -c /tmp/src").split()[0]


def test_a_pipe_does_not_add_a_byte_to_a_byte_copier() -> None:
    """`cat f | md5sum` disagreed with `md5sum f`, and `cat f | wc -c` with `wc -c f`.

    The pipe boundary appended a terminator to every producer. That is right for `ls` and
    wrong for `cat`/`head`/`tail`, which copy bytes: the same file hashed two ways in two
    consecutive commands.
    """
    host = VirtualHost()
    host.run("printf 'abc' > /tmp/nl0")
    assert host.run("cat /tmp/nl0 | wc -c").strip() == "3"
    assert host.run("cat /tmp/nl0 | md5sum").split()[0] == host.run("md5sum /tmp/nl0").split()[0]
    assert host.run("head -1 /tmp/nl0").strip() == "abc"
    assert host.run("head -1 /tmp/nl0 | wc -c").strip() == "3"


def test_wc_counts_newlines_like_gnu_wc() -> None:
    """`wc -l` counted LINES, so a file with no trailing newline reported one too many.

    "abc" is 0 lines to GNU wc and was 1 here; "x\ny" is 1 and was 2. The old comment chose
    splitlines() to stop `wc -l f` and `cat f | wc -l` disagreeing — but the disagreement was
    the pipe inventing a terminator for `cat`, so both paths were wrong together.
    """
    host = VirtualHost()
    host.run("printf 'abc' > /tmp/n0")
    host.run("printf 'x\ny' > /tmp/n1")
    host.run("printf 'a\nb\n' > /tmp/n2")
    for path, newlines, size in (("/tmp/n0", "0", "3"), ("/tmp/n1", "1", "3"),
                                 ("/tmp/n2", "2", "4")):
        assert host.run(f"wc -l {path}").split()[0] == newlines, path
        assert host.run(f"wc -c {path}").split()[0] == size, path
    # the two paths still agree, which is what the old comment was protecting
    for path in ("/tmp/n0", "/tmp/n1", "/tmp/n2"):
        assert host.run(f"wc -l {path}").split()[0] == \
            host.run(f"cat {path} | wc -l").strip(), path


def test_baked_text_files_end_with_a_newline() -> None:
    """`wc -l /etc/passwd` said 23 for 24 accounts, and `getent passwd | wc -l` said 24.

    Every generated table was assembled by joining lines, so none ended with a newline. A
    real /etc/passwd does, and the disagreement between the two commands was the tell.
    """
    host = VirtualHost()
    body = host.run("cat /etc/passwd")
    assert body.endswith("\n"), "a text file on a real filesystem ends with a newline"
    assert int(host.run("wc -l /etc/passwd").split()[0]) == len(body.splitlines())
    assert host.run("getent passwd | wc -l").strip() == \
        host.run("wc -l /etc/passwd").split()[0]
    assert host.run("tail -c 1 /etc/passwd").strip() == ""


# --- one inode, one answer: stat / ls / find must agree --------------------------

def _short_stamp(epoch: int) -> str:
    """The form `ls -l` prints: `Mon DD HH:MM` when recent, `Mon DD  YYYY` when old.

    GNU ls switches to the year once a file is more than about six months old — the year
    IS the signal that the file is old. Every baked-in file here is older than that, so
    this compares the year form against `stat`, which names the year outright.
    """
    from datetime import datetime, timezone

    moment = datetime.fromtimestamp(epoch, timezone.utc)
    return f"{moment.strftime('%b')} {moment.day:2d}  {moment.year}"


def test_stat_and_ls_report_the_same_mtime() -> None:
    """`stat` said EVERY baked-in file was modified at the same instant; `ls -l` did not.

    `_stat_one` fell back to the constant `_BOOT_EPOCH - 86_400` while `ls -l` and
    `find -newermt` both read `_baked_mtime`. So `ls -l /etc/passwd` said Jan 15, `stat
    /etc/passwd` said one date for the whole filesystem, and `find -newermt` filtered on a
    third value — three views of one inode. A filesystem whose every file shares one mtime is
    the same impossibility as every file sharing one inode (capstone F1).
    """
    host = VirtualHost()
    stamps = set()
    for path in ("/etc/passwd", "/etc/shadow", "/usr/bin/bash", "/etc/crontab",
                 "/var/log/syslog"):
        epoch = int(host.run(f"stat -c %Y {path}").strip())
        stamps.add(epoch)
        assert _short_stamp(epoch) in host.run(f"ls -l {path}"), path
        assert f"Modify: {host.run(f'stat -c %y {path}').strip()[:10]}" in host.run(
            f"stat {path}"), path
    assert len(stamps) > 1, "every file on the box reported one identical mtime"


def test_stat_epoch_specifiers_are_seconds_since_epoch() -> None:
    """`stat -c %Y` printed a DATE, so shell arithmetic on it was nonsense.

    `%X`/`%Y`/`%Z`/`%W` are epoch seconds in GNU stat and are what scripts read:
    `mt=$(stat -c %Y f); now=$(date +%s); echo $((now-mt))`. Returning the human stamp made
    that expression fail while `date +%s` in the same session answered in epoch — two
    commands disagreeing about the clock.
    """
    host = VirtualHost()
    now = int(host.run("date +%s").strip())
    for spec in ("%X", "%Y", "%Z", "%W"):
        value = host.run(f"stat -c {spec} /etc/passwd").strip()
        assert value.lstrip("-").isdigit(), f"{spec} -> {value!r} is not an epoch"
        # a file cannot have been modified in the future
        assert int(value) <= now, (spec, value, now)
    # the human specifiers stay human
    assert "-" in host.run("stat -c %y /etc/passwd")


def test_du_reports_the_operand_and_honours_its_flags() -> None:
    """`du` answered the constant `4096\t.` for every argument.

    It ignored the operand (`du -b /tmp/x` named `.`), ignored `-b` (apparent size) and
    ignored `-h`. So `du -b f` contradicted `wc -c f` and `stat -c %s f` about the same file
    in the same session, and `du -h` printed raw bytes where GNU prints `4.0K`.
    """
    host = VirtualHost()
    host.run("printf 'hello world' > /tmp/d12")        # 11 bytes
    assert host.run("du -b /tmp/d12").strip() == "11\t/tmp/d12"
    assert host.run("du /tmp/d12").split()[0] == "4"    # one 4 KiB block
    assert host.run("du -h /tmp/d12").startswith("4.0K")
    assert host.run("du -b /tmp/d12").split()[0] == host.run("wc -c /tmp/d12").split()[0]
    # a directory sums its subtree, and names it
    total = host.run("du -s /usr").strip()
    assert total.endswith("/usr"), total
    assert int(total.split()[0]) > 4


def test_ls_lists_every_path_stat_can_see() -> None:
    """`ls /usr/bin` omitted five binaries that `which`, `stat` and `find` all served.

    The curated entry lists were maintained by hand while `find` and glob expansion read the
    content table, so the two disagreed: `chsh`, `gpasswd`, `newgrp`, `pkexec` and
    `fusermount3` were missing from `/usr/bin`, `lastlog` from `/var/log`, and `sshd_config`
    from `/etc/ssh`. `echo /usr/bin/ch*` even expanded to `/usr/bin/chsh` that `ls` denied.
    This is the converse of the project's `LISTED => ANSWERABLE` gate.
    """
    host = VirtualHost()
    for directory, name in (("/usr/bin", "chsh"), ("/usr/bin", "pkexec"),
                            ("/var/log", "lastlog"), ("/etc/ssh", "sshd_config"),
                            ("/proc", "cpuinfo")):
        assert name in host.run(f"ls {directory}").split(), (directory, name)
        # whatever `ls` omits must not be readable either — it is, so `ls` was wrong
        assert "No such file" not in host.run(f"stat {directory}/{name}")
    # the listing and the glob now read the same source
    globbed = {entry.rsplit("/", 1)[-1] for entry in host.run("echo /usr/bin/*").split()}
    for name in host.run("ls /usr/bin").split():
        assert name in globbed, name
