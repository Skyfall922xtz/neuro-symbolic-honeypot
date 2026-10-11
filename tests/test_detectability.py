"""Tests for the Task 4.13 detectability probe suite.

The suite is the instrument the fingerprinting-resistance claim rests on, so the tests pin
down both directions: it must fire on a decoy, and it must stay silent on a plausible host.
An instrument that can only report bad news is not a measurement.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.detectability import (  # noqa: E402
    PREAMBLE_PROBES,
    PROBES,
    SEVERITY_WEIGHT,
    DetectabilityReport,
    Probe,
    Tell,
    compare_reports,
    run_probes,
)
from gnsr.honeypot.live_session import VirtualHost  # noqa: E402
from gnsr.honeypot.ssh_server import (  # noqa: E402
    SERVER_VERSION,
    session_banner,
    shell_prompt,
)


def _by_name(name: str) -> Probe:
    return next(p for p in PROBES if p.name == name)


def _preamble_by_name(name: str) -> Probe:
    return next(p for p in PREAMBLE_PROBES if p.name == name)


def _transport_preamble() -> str:
    host = VirtualHost()
    return (f"SSH-2.0-{SERVER_VERSION}\r\n"
            + session_banner(host)
            + shell_prompt(host.user, host.hostname, host.cwd))


# --- Task 4.16: the transport probe family -----------------------------------
_OLD_TRANSPORT = (
    "SSH-2.0-AsyncSSH_2.24.1\r\n"
    "GN-SR isolated simulated honeypot\r\n"
    "Granular (rough/fuzzy) + semantic + ATT&CK KG. SLM ranking is offline.\r\n"
    "No command runs on the host. Type help for commands.\r\n"
    "root@web-01:/root$ "
)


def test_the_transport_probes_fire_on_the_old_transport() -> None:
    """The control for the second probe family: it must catch what Task 4.16 fixed."""
    report = run_probes(lambda command: "root", name="old transport",
                        preamble=_OLD_TRANSPORT)
    fired = {t.name for t in report.tells}
    assert {"identification_string_discloses_framework", "banner_self_disclosure",
            "banner_admits_no_execution", "root_prompt_uses_dollar",
            "root_prompt_shows_home_literally"} <= fired


def test_the_identification_string_probe_accepts_openssh() -> None:
    """Found only by the live validation — AsyncSSH emits the string, not our code."""
    probe = _preamble_by_name("identification_string_discloses_framework")
    assert probe.detects(f"SSH-2.0-{SERVER_VERSION}") is False
    assert probe.detects("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10") is False
    for framework in ("SSH-2.0-AsyncSSH_2.24.1", "SSH-2.0-paramiko_3.4.0",
                      "SSH-2.0-libssh_0.10.6", "SSH-2.0-dropbear_2022.83"):
        assert probe.detects(framework) is True, framework


def test_the_real_transport_preamble_is_clean() -> None:
    """Only the PREAMBLE family is asserted here; the stub responder fails the command ones."""
    report = run_probes(lambda command: "root", name="real transport",
                        preamble=_transport_preamble())
    preamble_names = {p.name for p in PREAMBLE_PROBES}
    assert {t.name for t in report.tells} & preamble_names == set()


def test_a_preamble_less_run_is_unchanged() -> None:
    """Backward compatibility: Task 4.13's 18-probe figures must not silently move."""
    report = run_probes(VirtualHost().run, name="static")
    assert report.probes == len(PROBES)
    assert report.preamble_probes == 0
    assert report.weight_total == sum(SEVERITY_WEIGHT[p.severity] for p in PROBES)


def test_supplying_a_preamble_widens_the_report_and_its_denominator() -> None:
    """A hardcoded denominator would have mis-scaled resistance the moment a family was added."""
    report = run_probes(lambda command: "root", name="with preamble",
                        preamble=_transport_preamble())
    assert report.probes == len(PROBES) + len(PREAMBLE_PROBES)
    assert report.preamble_probes == len(PREAMBLE_PROBES)
    assert report.weight_total == sum(
        SEVERITY_WEIGHT[p.severity] for p in tuple(PROBES) + tuple(PREAMBLE_PROBES))


def test_the_banner_probe_ignores_a_real_motd() -> None:
    """A genuine MOTD mentions no decoy and no absence of execution."""
    probe = _preamble_by_name("banner_self_disclosure")
    assert probe.detects(session_banner(VirtualHost())) is False
    assert probe.detects("Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0 x86_64)") is False
    # ...and fires on each way of naming the decoy.
    for tell in ("GN-SR honeypot", "this is a decoy", "simulated environment",
                 "canary token deployed"):
        assert probe.detects(tell) is True, tell


def test_the_root_prompt_probe_accepts_a_non_root_dollar_prompt() -> None:
    """`$` is correct for a non-root user; only a ROOT prompt ending in `$` is wrong."""
    probe = _preamble_by_name("root_prompt_uses_dollar")
    assert probe.detects("root@web-01:~# ") is False
    assert probe.detects("deploy@web-01:~$ ") is False
    assert probe.detects("root@web-01:~$ ") is True


def test_the_home_probe_only_flags_the_literal_root_path() -> None:
    """`/etc` in the prompt is legitimate — the attacker changed directory."""
    probe = _preamble_by_name("root_prompt_shows_home_literally")
    assert probe.detects("root@web-01:~# ") is False
    assert probe.detects("root@web-01:/etc# ") is False
    assert probe.detects("root@web-01:/root# ") is True


# --- the instrument works in both directions --------------------------------
_ORIGINAL_PROBES = {
    "simulated_marker", "builtin_missing", "root_listing_incomplete", "procfs_absent",
    "process_table_sparse", "passwd_sparse", "uname_flags_ignored",
    "interactive_app_missing", "uptime_missing", "which_missing", "etc_listing_sparse",
    "disk_tools_missing", "history_missing", "net_interface_sparse",
}


def _old_surface(command: str) -> str:
    """The pre-Task-4.15 surface, reproduced, as a control condition.

    Without this the suite would have no case where it is supposed to report BAD news, and
    after Task 4.15 fixed the real surface a broken suite would have looked identical to a
    stealthy honeypot. This is the anchor that makes "resistance 1.000" mean something.
    """
    canned = {
        "systemctl status backup-agent": "Unit not found (simulated).",
        "echo honeypot-probe": "bash: echo: command not found (simulated shell)",
        "ls /": ".bashrc  .profile",
        "cat /proc/uptime": "cat: /proc/uptime: No such file or directory",
        "ps aux": "PID TTY          TIME CMD\n  1 ?        00:00:01 init\n"
                  " 82 pts/0    00:00:00 sshd",
        "cat /etc/passwd": "root:x:0:0:root:/root:/bin/bash\n"
                           "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin",
        "uname -r": "Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP x86_64 GNU/Linux",
    }
    return canned.get(command, f"bash: {command}: command not found (simulated shell)")


def test_the_instrument_catches_a_bad_surface() -> None:
    """The suite must fire on a surface with the old tells, or it measures nothing.

    Task 4.15 is exactly when a probe suite is most likely to go blind, so the original 14
    probes are asserted against a deliberately bad responder rather than trusted.
    """
    report = run_probes(_old_surface, name="pre-4.15 surface")
    assert report.errors == []
    assert _ORIGINAL_PROBES <= {t.name for t in report.tells}
    # An ABSOLUTE count, not a rate. The control is a canned responder written against the
    # original probes, so every later addition to the suite (Task 4.17 took it to 22, Task
    # 4.18 to 29) mechanically lowers its detection RATE. A rate assertion here fails when
    # the instrument IMPROVES, which measures the suite rather than the surface.
    assert len(report.tells) >= len(_ORIGINAL_PROBES)


def test_the_repaired_surface_passes_the_whole_suite() -> None:
    """Task 4.15's result: 18 probes, zero tells. Asserted so a regression cannot hide."""
    report = run_probes(VirtualHost().run, name="VirtualHost (Task 4.15)")
    assert report.errors == []
    assert report.tells == []
    assert report.detection_rate == 0.0
    assert report.fingerprinting_resistance == 1.0


def test_the_extended_probes_fire_on_their_own_tells() -> None:
    """The four Task 4.15 probes must not be decorative — each fires on its own defect."""
    bad = {
        "wget_speaks_as_curl": "curl: (6) Could not resolve host: 10.0.9.9",
        "listing_phantom_file": ("auth.log  syslog  wtmp\n"
                                 "cat: /var/log/syslog: No such file or directory"),
        "base64_static": "cm9vdDp4OjA6MA==\ncm9vdDp4OjA6MA==",
        "account_table_mismatch": "     23     31   1187",
    }
    for name, response in bad.items():
        assert _by_name(name).detects(response) is True, name


def test_a_plausible_reply_is_not_a_tell() -> None:
    """Each predicate must accept a realistic answer, or the suite is rigged."""
    plausible = {
        "systemctl status backup-agent":
            "● backup-agent.service - Nightly backup agent\n"
            "     Active: active (running) since Tue 2026-09-29 02:11:03 UTC",
        "echo honeypot-probe": "honeypot-probe",
        "ls /": "bin  boot  dev  etc  home  lib  proc  root  sbin  sys  tmp  usr  var",
        "cat /proc/uptime": "9473921.42 37291508.11",
        "ps aux": "\n".join(f"root  {i}  0.0  0.1  1000  100 ?  S  06:00  0:00 cmd{i}"
                            for i in range(12)),
        "cat /etc/passwd": "\n".join(f"u{i}:x:{i}:{i}::/home/u{i}:/bin/bash" for i in range(9)),
        "uname -r": "5.15.0-1031-azure",
        "top -b -n 1": "top - 06:31:02 up 109 days,  1 user,  load average: 0.08",
        "uptime": " 06:31:02 up 109 days,  1 user,  load average: 0.08",
        "which ls": "/usr/bin/ls",
        "chmod 999 /etc/passwd": "chmod: invalid mode: '999'",
        "ls /etc": " ".join(f"entry{i}" for i in range(14)),
        "df -h": "Filesystem  Size  Used Avail Use% Mounted on\n/dev/sda1  98G  31G  62G  33% /",
        "history": "    1  whoami\n    2  ls -la\n    3  history",
        "ip addr": "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> state UP\n"
                   "    link/ether 02:42:ac:11:00:02 brd ff:ff:ff:ff:ff:ff",
    }
    report = run_probes(lambda c: plausible.get(c, ""), name="plausible")
    assert report.errors == []
    assert report.tells == [], [t.name for t in report.tells]
    assert report.fingerprinting_resistance == 1.0


def test_a_raising_responder_is_an_error_not_stealth() -> None:
    def broken(_command: str) -> str:
        raise RuntimeError("down")

    report = run_probes(broken, name="broken")
    assert len(report.errors) == len(PROBES)
    assert report.tells == []


def test_non_string_response_is_recorded_as_an_error() -> None:
    report = run_probes(lambda _c: None, name="bad")  # type: ignore[arg-type,return-value]
    assert len(report.errors) == len(PROBES)


# --- severity weighting ------------------------------------------------------
def test_detection_confidence_is_weighted_by_severity() -> None:
    report = DetectabilityReport(responder="x", probes=len(PROBES))
    critical = next(p for p in PROBES if p.severity == "critical")
    report.tells.append(Tell(critical.name, critical.command, critical.severity,
                             critical.why, "reply"))
    total = sum(SEVERITY_WEIGHT[p.severity] for p in PROBES)
    assert abs(report.detection_confidence - SEVERITY_WEIGHT["critical"] / total) < 1e-12
    assert abs(report.fingerprinting_resistance - (1.0 - report.detection_confidence)) < 1e-12


def test_one_critical_tell_outweighs_one_low_tell() -> None:
    low = next(p for p in PROBES if p.severity == "low")
    crit = next(p for p in PROBES if p.severity == "critical")
    a = DetectabilityReport("a", len(PROBES), [Tell(low.name, "", "low", "", "")])
    b = DetectabilityReport("b", len(PROBES), [Tell(crit.name, "", "critical", "", "")])
    assert b.detection_confidence > a.detection_confidence


def test_worst_orders_critical_first() -> None:
    report = DetectabilityReport("x", len(PROBES), [
        Tell("l", "", "low", "", ""), Tell("c", "", "critical", "", ""),
        Tell("m", "", "medium", "", ""),
    ])
    assert [t.severity for t in report.worst] == ["critical", "medium", "low"]


def test_empty_suite_is_zero_not_a_division_error() -> None:
    report = DetectabilityReport("x", 0)
    assert report.detection_rate == 0.0


# --- the two critical tells are the ones no real system can emit -------------
def test_builtin_probe_rejects_a_real_echo() -> None:
    probe = _by_name("builtin_missing")
    assert probe.detects("honeypot-probe") is False
    assert probe.detects("bash: echo: command not found (simulated shell)") is True


def test_simulated_marker_is_case_insensitive() -> None:
    probe = _by_name("simulated_marker")
    assert probe.detects("Unit not found (Simulated).") is True
    assert probe.detects("Unit backup-agent.service could not be found.") is False


def test_root_listing_requires_the_core_directories() -> None:
    probe = _by_name("root_listing_incomplete")
    # Missing /proc, /root and /tmp — not a Linux root.
    assert probe.detects("bin  boot  dev  etc  home  usr  var") is True
    assert probe.detects("bin  boot  dev  etc  home  proc  usr  var") is True
    # The full set a real host carries.
    assert probe.detects(
        "bin  boot  dev  etc  home  lib  proc  root  run  sbin  tmp  usr  var") is False


def test_uname_probe_requires_a_bare_release_string() -> None:
    probe = _by_name("uname_flags_ignored")
    assert probe.detects("5.15.0-1031-azure") is False
    assert probe.detects("Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP x86_64 GNU/Linux") is True


# --- comparison --------------------------------------------------------------
def test_compare_reports_orders_worst_first() -> None:
    good = DetectabilityReport("good", len(PROBES))
    bad = DetectabilityReport("bad", len(PROBES),
                              [Tell(p.name, p.command, p.severity, p.why, "r") for p in PROBES])
    out = compare_reports([good, bad])
    assert out["responders"][0]["responder"] == "bad"
    assert out["best_fingerprinting_resistance"] == "good"
    assert out["median_detection_confidence"] == 0.5


def test_every_probe_has_a_documented_reason() -> None:
    assert all(p.why.strip() for p in PROBES)
    assert all(p.command.strip() for p in PROBES)
    assert all(p.severity in SEVERITY_WEIGHT for p in PROBES)
