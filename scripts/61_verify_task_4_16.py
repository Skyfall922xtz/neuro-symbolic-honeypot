#!/usr/bin/env python3
"""Task 4.16 gate — the transport surface is measured, and the attacker is not told.

What this gate exists to catch:

1. **A surface no command probe can see.** Task 4.13/4.15 measured the reply to a command.
   The login banner and the shell prompt are emitted by the TRANSPORT, before any command
   exists, so the command suite was structurally blind to them. The old banner named the
   project, used the word "simulated", and stated that no command runs on the host.
2. **Telemetry leaking to the attacker.** The defender's `[intent]`/`[defender]` reasoning
   used to be written to the CLIENT's terminal unconditionally. An attacker who can read the
   inferred tactic, its confidence and the deception decision has nothing left to be deceived
   about. It must be opt-in, and the operator must still receive it.
3. **A refactor that moved Task 4.13's numbers.** A preamble-less run must report exactly the
   same probe count and denominator as before.
4. **A denial that is itself a tell.** `ssh host 'whoami'` was refused with a message naming
   the simulation — both a tell and an invitation to keep probing.
"""

from __future__ import annotations

import ast
import json
import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from gnsr.eval.detectability import (  # noqa: E402
    PREAMBLE_PROBES,
    PROBES,
    SEVERITY_WEIGHT,
    run_probes,
)
from gnsr.honeypot.live_session import LiveTurn, VirtualHost  # noqa: E402
from gnsr.honeypot.ssh_server import (  # noqa: E402
    SERVER_VERSION,
    _interactive_process,
    session_banner,
    shell_prompt,
    start_server_async,
)

SOURCE = ROOT / "src" / "gnsr" / "honeypot" / "ssh_server.py"
REPORT = ROOT / "reports" / "task_4_16_transport.md"
PROCESSED = ROOT / "data" / "processed"
LIVE_JSON = PROCESSED / "live_transport.json"
LIVE_TRANSCRIPT = PROCESSED / "live_transport_transcript.txt"

OLD_TRANSPORT = (
    # Historically accurate: AsyncSSH announced itself here until this task set
    # `server_version`, and that was found only by the live validation.
    "SSH-2.0-AsyncSSH_2.24.1\r\n"
    "GN-SR isolated simulated honeypot\r\n"
    "Granular (rough/fuzzy) + semantic + ATT&CK KG. SLM ranking is offline.\r\n"
    "No command runs on the host. Type help for commands.\r\n"
    "root@web-01:/root$ "
)

checks: list[tuple[bool, str, str]] = []


def add(ok: object, label: str, detail: str = "") -> None:
    checks.append((bool(ok), label, detail))


def _emit(rows: list[tuple[bool, str, str]]) -> int:
    passed = sum(1 for ok, _, _ in rows if ok)
    for ok, label, detail in rows:
        print(f"  [{'PASS' if ok else 'FAIL'}] {label}" + (f" — {detail}" if detail else ""))
    print(f"\n{passed}/{len(rows)} checks passed")
    return 0 if passed == len(rows) else 1


# --- minimal fakes so the handler can be driven without a socket --------------
class _Stream:
    def __init__(self) -> None:
        self.writes: list[str] = []

    def write(self, value: str) -> None:
        self.writes.append(value)


class _Reader:
    def __init__(self, data: str) -> None:
        self.data = data

    async def read(self, _n: int) -> str:
        data, self.data = self.data, ""
        return data


class _Process:
    def __init__(self, data: str = "", *, command=None, subsystem=None,
                 term_type="xterm") -> None:
        self.stdin = _Reader(data)
        self.stdout = _Stream()
        self.stderr = _Stream()
        self.command = command
        self.subsystem = subsystem
        self.term_type = term_type
        self.exit_status = None

    def exit(self, status: int) -> None:
        self.exit_status = status


class _Engine:
    def __init__(self) -> None:
        self.session_id = "gate-session"
        self.host = SimpleNamespace(user="root", hostname="web-01", cwd="/root")
        self.closed = False
        self.commands: list[str] = []

    def process(self, command: str):
        self.commands.append(command)
        # A REAL LiveTurn. A SimpleNamespace here silently lost the disposition fields Task
        # 4.17 added, and the gate crashed rather than failing a check. Constructing the
        # dataclass means the fake cannot drift from the type it stands in for.
        return LiveTurn(
            session_id=self.session_id, index=len(self.commands) - 1, command=command,
            response="root", action="observe", mode="baseline", verdict="unknown",
            confidence=0.0, candidate_count=0, top_candidates=[], uncertainty=0.0,
            survivors=0, latency_ms=0.1, posture="benign",
            disposition_summary="BENIGN (0.50) — system reconnaissance",
        )


class _Hub:
    def __init__(self) -> None:
        self.history: list = []

    def publish(self, event_type: str, data: dict) -> None:
        self.history.append(SimpleNamespace(type=event_type, data=data))


def _run(process, *, operator_telemetry=False, hub=None) -> str:
    asyncio.run(_interactive_process(process, _Engine, asyncio.Semaphore(1), 5,
                                     event_hub=hub, operator_telemetry=operator_telemetry))
    return "".join(process.stdout.writes)


def main() -> int:
    # --- the family exists and is well-formed --------------------------------
    add(len(PREAMBLE_PROBES) == 5, "the transport probe family has 5 probes",
        str(len(PREAMBLE_PROBES)))
    add({p.severity for p in PREAMBLE_PROBES} == {"critical", "medium"},
        "the transport family uses the severity bands it claims",
        str(sorted({p.severity for p in PREAMBLE_PROBES})))
    add(all(p.command.startswith("<") for p in PREAMBLE_PROBES),
        "transport probes are labelled as transport, not as commands")

    # --- the identification string names a real sshd -------------------------
    add(SERVER_VERSION.startswith("OpenSSH_"),
        "the SSH identification string names OpenSSH", SERVER_VERSION)
    add(not any(f in SERVER_VERSION.lower() for f in
                ("asyncssh", "paramiko", "libssh", "twisted", "cowrie", "golang")),
        "the identification string names no honeypot framework")
    id_probe = next(p for p in PREAMBLE_PROBES
                    if p.name == "identification_string_discloses_framework")
    add(id_probe.detects("SSH-2.0-AsyncSSH_2.24.1") is True,
        "the identification probe catches the framework default")
    add(id_probe.detects(f"SSH-2.0-{SERVER_VERSION}") is False,
        "the identification probe accepts what we actually send")
    add("server_version" in SOURCE.read_text(encoding="utf-8"),
        "the server actually passes server_version to AsyncSSH")

    # --- the control: the instrument catches the OLD transport ---------------
    old = run_probes(lambda command: "root", name="old transport", preamble=OLD_TRANSPORT)
    fired = {t.name for t in old.tells}
    expected = {p.name for p in PREAMBLE_PROBES}
    add(expected <= fired, "the transport family catches the pre-4.16 transport",
        str(sorted(expected - fired)))
    add(old.preamble_probes == len(PREAMBLE_PROBES)
        and old.probes == len(PROBES) + len(PREAMBLE_PROBES),
        "the report widens to include the transport family",
        f"{old.probes} probes")
    add(old.weight_total == sum(
        SEVERITY_WEIGHT[p.severity] for p in tuple(PROBES) + tuple(PREAMBLE_PROBES)),
        "the denominator includes the transport family's weight", str(old.weight_total))

    # --- the real transport is clean ----------------------------------------
    host = VirtualHost()
    banner = session_banner(host)
    prompt = shell_prompt(host.user, host.hostname, host.cwd)
    live = run_probes(lambda command: "root", name="real transport",
                      preamble=banner + prompt)
    live_fired = {t.name for t in live.tells} & expected
    add(live_fired == set(), "the real transport preamble fires on NO transport probe",
        str(sorted(live_fired)))

    # --- the banner says nothing about being a decoy -------------------------
    add(banner.startswith("Welcome to Ubuntu 22.04.4 LTS"),
        "the banner is a real Ubuntu MOTD")
    for phrase in ("GN-SR", "simulated", "honeypot", "decoy", "No command runs"):
        add(phrase.lower() not in banner.lower(), f"the banner does not say: {phrase}")

    # --- the prompt is what bash renders ------------------------------------
    add(shell_prompt("root", "web-01", "/root") == "root@web-01:~# ",
        "root at $HOME gets `~` and `#`")
    add(shell_prompt("root", "web-01", "/etc") == "root@web-01:/etc# ",
        "root elsewhere gets the real path and `#`")
    add(shell_prompt("deploy", "web-01", "/home/deploy") == "deploy@web-01:~$ ",
        "a non-root user gets `$`")
    add(shell_prompt("deploy", "web-01", "/home/deploy/app") == "deploy@web-01:~/app$ ",
        "a subdirectory of $HOME is `~/sub`")

    # --- telemetry is opt-in, and the operator still gets it ----------------
    clean = _run(_Process("whoami\r\n"))
    add("[defender]" not in clean and "[intent]" not in clean,
        "the DEFAULT terminal carries no defender telemetry")
    add("root" in clean, "the fake shell still answers by default")

    noisy = _run(_Process("whoami\r\n"), operator_telemetry=True)
    add("[defender] action=observe" in noisy and "[intent] tactic=" in noisy,
        "operator telemetry is available when explicitly enabled")
    merged = [ln for ln in noisy.splitlines()
              if ln.strip() == "root" and ("[intent]" in ln or "[defender]" in ln)]
    add(not merged, "telemetry lines never merge into the command's own output")

    hub = _Hub()
    _run(_Process("whoami\r\n"), hub=hub)
    observed = [e for e in hub.history if e.type == "command_observed"]
    add(len(observed) == 1 and observed[0].data.get("action") == "observe",
        "the operator receives the reasoning through the dashboard hub")
    add(observed[0].data.get("response") == "root",
        "the hub payload carries the response the client saw")

    # --- exec is served, not refused ----------------------------------------
    exec_process = _Process("", command="whoami")
    exec_out = _run(exec_process)
    add(exec_process.exit_status == 0, "an exec request exits 0", str(exec_process.exit_status))
    add("root" in exec_out, "an exec request is answered")
    add("Welcome to Ubuntu" not in exec_out and "root@web-01" not in exec_out,
        "an exec request gets no banner and no prompt, as sshd does")
    add("[defender]" not in exec_out, "an exec request carries no defender telemetry")

    refused = _Process("", subsystem="sftp")
    _run(refused)
    add(refused.exit_status == 1, "a subsystem request is refused")
    add("simulated" not in "".join(refused.stderr.writes).lower(),
        "the subsystem refusal does not name the simulation")

    no_pty = _Process("whoami\r\n", term_type=None)
    no_pty_out = _run(no_pty)
    add(no_pty.exit_status == 0, "a shell with no PTY is SERVED, as sshd does",
        str(no_pty.exit_status))
    add("root" in no_pty_out, "a shell with no PTY is still answered")
    add("PTY allocation" not in no_pty_out and not no_pty.stderr.writes,
        "no offline-invented PTY refusal is emitted")

    # --- no self-disclosing literal survives in the source -------------------
    # Checked over STRING LITERALS, not raw text: the comments legitimately quote the old
    # banner to explain why it was a tell.
    literals = [node.value for node in ast.walk(ast.parse(SOURCE.read_text(encoding="utf-8")))
                if isinstance(node, ast.Constant) and isinstance(node.value, str)]
    joined = "\n".join(literals)
    for phrase in ("GN-SR isolated", "No command runs on the host",
                   "interactive simulated PTY"):
        add(phrase not in joined, f"no string the transport can emit contains: {phrase}")

    # --- the defaults are the safe ones -------------------------------------
    import inspect

    for func in (_interactive_process, start_server_async):
        default = inspect.signature(func).parameters["operator_telemetry"].default
        add(default is False, f"{func.__name__} defaults operator_telemetry to False")

    # --- backward compatibility ---------------------------------------------
    plain = run_probes(VirtualHost().run, name="no preamble")
    add(plain.probes == len(PROBES) and plain.preamble_probes == 0,
        "a preamble-less run reports exactly the command probes",
        f"{plain.probes}")
    add(plain.weight_total == sum(SEVERITY_WEIGHT[p.severity] for p in PROBES),
        "a preamble-less run keeps Task 4.13's denominator")

    # --- the LIVE capture ----------------------------------------------------
    # Everything above is asserted against the banner and prompt FUNCTIONS. That is not the
    # same as the bytes on the wire, and the difference caught two real defects: AsyncSSH
    # announcing itself in the identification string, and an offline-written PTY refusal.
    if LIVE_JSON.exists():
        live = json.loads(LIVE_JSON.read_text(encoding="utf-8"))
        facts = live.get("transport", {})
        add(not facts.get("identification_names_framework"),
            "the LIVE identification string names no framework",
            str(facts.get("identification")))
        add(facts.get("identification", "").startswith("OpenSSH_"),
            "the LIVE identification string names OpenSSH")
        add(facts.get("crlf_line_endings") is True,
            "the LIVE transport sends CRLF line endings")
        add(facts.get("all_prompts_root_marker") is True,
            "every LIVE prompt uses `#` for root",
            str(facts.get("prompt_cwds")))
        add(facts.get("telemetry_leaked") is False,
            "no defender telemetry reached the LIVE client")
        add(facts.get("self_disclosure_in_transcript") is False,
            "the LIVE transcript contains no self-disclosure")
        add(facts.get("probe_commands_captured") == len(PROBES),
            "the capture exercises every command probe",
            f"{facts.get('probe_commands_captured')}/{len(PROBES)}")
        add(facts.get("prompt_count", 0) > 30,
            "the LIVE session ran a substantial command count",
            str(facts.get("prompt_count")))
        live_report = live["detectability"]["responders"][0]
        add(live_report["tells"] == 0,
            "the LIVE capture fires on NO probe", str(live_report["tells"]))
        add(live_report["fingerprinting_resistance"] == 1.0,
            "the LIVE fingerprinting resistance is 1.000",
            str(live_report["fingerprinting_resistance"]))
        add(LIVE_TRANSCRIPT.exists() and LIVE_TRANSCRIPT.stat().st_size > 5000,
            "the raw transcript is committed as evidence",
            f"{LIVE_TRANSCRIPT.stat().st_size if LIVE_TRANSCRIPT.exists() else 0} bytes")
    else:
        add(False, "the live capture exists", str(LIVE_JSON))

    # --- the report states the finding --------------------------------------
    text = REPORT.read_text(encoding="utf-8").lower() if REPORT.exists() else ""
    add(bool(text), "the task report exists")
    for phrase in ("banner", "prompt", "telemetry", "opt-in", "exec", "transport",
                   "identification", "live"):
        add(phrase in text, f"report states: {phrase}")

    return _emit(checks)


if __name__ == "__main__":
    sys.exit(main())
