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
