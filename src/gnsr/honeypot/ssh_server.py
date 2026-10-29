"""Optional AsyncSSH transport for the non-executing virtual honeypot.

Safety posture:
- The transport is opt-in and has no import-time socket or filesystem side effects.
- The default listener is loopback-only; non-loopback binds require explicit opt-in.
- Non-loopback clients must match an explicit IPv4 allowlist.
- Authentication is public-key-only, using the configured authorized-keys file.
- Interactive PTY shells and non-interactive exec requests are both served from the
  synthetic host; subsystems and forwarding are denied.
- No external command, process, host path, real filesystem, or real network action is run.
- Defender telemetry is published to the dashboard event hub and is NOT written to the
  attacker's terminal unless `operator_telemetry=True` is passed explicitly.

"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .live_session import LiveSessionEngine, MAX_COMMAND_LENGTH

LOG = logging.getLogger(__name__)
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 2222
MAX_SESSIONS = 2
# Kept for callers that pass an explicit set, but no longer used to REFUSE a client: real
# sshd accepts any terminal type, so rejecting an unusual TERM (xterm-kitty, screen, tmux)
# was itself a fingerprint. The only refusal left is "no PTY was requested at all".
ACCEPTED_SHELL_TERMINALS = frozenset({"xterm", "xterm-256color", "vt100"})
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
)


# ---------------------------------------------------------------------------
# The TRANSPORT surface (Task 4.16).
#
# The banner and the prompt are emitted by the transport, not by the command layer, so
# Task 4.13's probe suite — which only ever inspects command REPLIES — could not see either
# of them. Task 4.16 found that both were tells:
#
#   * the session banner named the project, used the word "simulated", and stated that no
#     command runs on the host. That is a CRITICAL tell, and it was emitted BEFORE the
#     attacker typed anything;
#   * the prompt used `$` for root (bash renders `#`) and printed `/root` where bash
#     prints `~`.
#
# Both are module-level functions so the probe suite can assert on the exact bytes offline,
# and so the transport and the probe cannot drift apart.
# ---------------------------------------------------------------------------
# The SSH identification string. AsyncSSH announces ITSELF by default — `AsyncSSH_2.24.1` —
# which names the honeypot framework before authentication and before the banner is ever sent.
# It is a critical tell, and no offline probe could see it, because AsyncSSH emits it rather
# than this module: only the live validation, reading a real client's `-vv` output, found it.
# This is what a patched Ubuntu 22.04 host reports.
SERVER_VERSION = "OpenSSH_8.9p1 Ubuntu-3ubuntu0.10"

# Frameworks that announce themselves in the identification string. Any of these is a
# give-away, so the preamble probe family checks the string as well as the banner.
_FRAMEWORK_SIGNATURES = re.compile(
    r"AsyncSSH|paramiko|libssh|Twisted|Cowrie|dropbear|Golang|crypto/ssh", re.I)


def _identification_string_discloses_framework(text: str) -> bool:
    """The SSH identification string must name a real sshd, not the framework behind it."""
    return bool(_FRAMEWORK_SIGNATURES.search(text))


def shell_prompt(user: str, hostname: str, cwd: str) -> str:
    """The bash prompt a real Ubuntu host renders: `\\u@\\h:\\w\\$`.

    Two details that are easy to get wrong and that an experienced attacker reads instantly:
    `\\$` renders as `#` for root and `$` otherwise, and `\\w` renders the home directory as
    `~` (including a subdirectory of it as `~/sub`).
    """
    home = "/root" if user == "root" else f"/home/{user}"
    if cwd == home:
        display = "~"
    elif cwd.startswith(home + "/"):
        display = "~" + cwd[len(home):]
    else:
        display = cwd
    return f"{user}@{hostname}:{display}{'#' if user == 'root' else '$'} "


def session_banner(host) -> str:
    """The login banner a real Ubuntu 22.04 host prints.

    This is the genuine MOTD, and every figure in it is consistent with the synthetic host
    the command layer serves (`ps aux` reports the same process count, `df -h` the same disk
    usage, `ip addr` the same address). An inconsistency between the banner and the shell
    would be exactly the kind of cross-command tell Task 4.15 added probes for.
    """
    hostname = getattr(host, "hostname", "web-01")
    return (
        "Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-1031-azure x86_64)\r\n"
        "\r\n"
        " * Documentation:  https://help.ubuntu.com\r\n"
        " * Management:     https://landscape.canonical.com\r\n"
        " * Support:        https://ubuntu.com/advantage\r\n"
        "\r\n"
        "  System information as of Sun Oct 11 14:32:07 UTC 2026\r\n"
        "\r\n"
        "  System load:  0.08               Processes:             118\r\n"
        "  Usage of /:   24.3% of 38.72GB   Users logged in:       1\r\n"
        "  Memory usage: 18%                IPv4 address for eth0: 10.0.0.12\r\n"
        "  Swap usage:   0%\r\n"
        "\r\n"
        "Expanded Security Maintenance for Applications is not enabled.\r\n"
        "\r\n"
        "0 updates can be applied immediately.\r\n"
        "\r\n"
        "The list of available updates is more than a week old.\r\n"
        "To check for new updates run: sudo apt update\r\n"
        "\r\n"
        "Last login: Sat Oct 10 09:02:11 2026 from 10.0.0.5\r\n"
    )



def _require_asyncssh():
    try:
        import asyncssh
    except ImportError as exc:  # pragma: no cover - exercised when optional dep absent
        raise RuntimeError(
            "AsyncSSH is optional; install it in the managed environment with "
            "`python -m pip install 'asyncssh>=2.24,<3'`."
        ) from exc
    return asyncssh


def _is_private_lab_ipv4(address: ipaddress.IPv4Address) -> bool:
    return any(address in network for network in _PRIVATE_NETWORKS)


def validate_bind(host: str, *, allow_private_bind: bool, allowed_clients: set[str]) -> str:
    """Permit IPv4 loopback or an explicitly allowed RFC1918 lab address."""
    address = ipaddress.ip_address(host)
    if not isinstance(address, ipaddress.IPv4Address):
        raise ValueError("only IPv4 loopback/private addresses are supported")
    if address.is_loopback:
        return str(address)
    if not _is_private_lab_ipv4(address):
        raise ValueError("only loopback or RFC1918 private bind addresses are allowed")
    if not allow_private_bind:
        raise ValueError("non-loopback bind requires explicit private-bind opt-in")
    if not allowed_clients:
        raise ValueError("private bind requires at least one allowed client IPv4 address")
    return str(address)


def normalize_allowlist(addresses: list[str] | tuple[str, ...]) -> set[str]:
    """Normalize and constrain client addresses to loopback or RFC1918 IPv4."""
    normalized: set[str] = set()
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not isinstance(ip, ipaddress.IPv4Address):
            raise ValueError("client allowlist only supports IPv4 addresses")
        if ip.is_unspecified or ip.is_multicast or not (ip.is_loopback or _is_private_lab_ipv4(ip)):
            raise ValueError("allowed clients must be loopback or RFC1918 private IPv4 addresses")
        normalized.add(str(ip))
    return normalized


@dataclass
class ServerRuntime:
    server: Any
    bind_host: str
    port: int

    async def close(self) -> None:
        self.server.close()
        await self.server.wait_closed()


def _server_base() -> type:
    """Resolve the asyncssh base class while keeping asyncssh an optional dependency.

    Subclassing ``asyncssh.SSHServer`` is deliberate. Across a connection's lifetime
    asyncssh invokes a wide set of server callbacks -- ``auth_completed``,
    ``validate_public_key``, the tap/tun and password-change hooks, and more. The base
    class supplies the documented no-op default for each one we do not care about, so a
    future asyncssh release that begins calling another callback cannot tear the
    transport down the way a hand-rolled duck-typed class did.
    """
    try:
        import asyncssh
    except ImportError:  # pragma: no cover - exercised when optional dep absent
        return object
    return asyncssh.SSHServer


class _PublicKeyOnlyServer(_server_base()):
    """AsyncSSH protocol enforcing peer IP restrictions and public-key auth."""

    def __init__(
        self,
        allowed_clients: set[str],
        authorized_client_key_path: Path,
        *,
        loopback_bind: bool,
    ) -> None:
        self.allowed_clients = allowed_clients
        self.authorized_client_key_path = authorized_client_key_path
        self.loopback_bind = loopback_bind
        self.peer_ip = ""
        self.peer_allowed = False
        self.conn = None

    def connection_made(self, conn) -> None:
        self.conn = conn
        peer = conn.get_extra_info("peername")
        self.peer_ip = str(peer[0]) if peer else ""
        try:
            peer_address = ipaddress.ip_address(self.peer_ip)
        except ValueError:
            peer_address = None
        self.peer_allowed = bool(
            peer_address
            and isinstance(peer_address, ipaddress.IPv4Address)
            and (
                (self.loopback_bind and peer_address.is_loopback)
                or self.peer_ip in self.allowed_clients
            )
        )
        LOG.info("SSH connection from %s", self.peer_ip or "unknown")
        if not self.peer_allowed:
            LOG.warning("Rejecting SSH peer not present in the client allowlist")
            conn.close()

    def connection_lost(self, exc) -> None:
        if exc:
            LOG.info("SSH connection ended: %s", type(exc).__name__)
        else:
            LOG.info("SSH connection ended")

    def begin_auth(self, username: str) -> bool:
        # Always require authentication. The authorized_client_keys option does
        # the key matching; returning False here would bypass key auth entirely.
        #
        # An unallowed peer is closed immediately — a firewall-shaped response, identical
        # for every username. A WRONG USERNAME must not be closed, because that produced a
        # differential: a valid user reached the key prompt while an invalid one was
        # dropped, which is a username-enumeration oracle — the same fingerprint this
        # project's transport probes exist to catch. So a wrong username gets an EMPTY
        # authorized-keys list and fails key auth the same way a wrong key does.
        #
        # The empty list must be a list, not "". asyncssh treats a str as a PATH and calls
        # read_authorized_keys(""), which resolves to '.' and raises PermissionError inside
        # the handshake — a louder tell than the oracle it replaced, plus a traceback in the
        # log. A list skips the path branch and yields an empty key set.
        if not self.peer_allowed:
            if self.conn:
                self.conn.close()
        elif self.conn:
            if username == "honeypot":
                self.conn.set_authorized_keys(str(self.authorized_client_key_path))
            else:
                self.conn.set_authorized_keys([])
        return True

    def public_key_auth_supported(self) -> bool:
        return True

    def password_auth_supported(self) -> bool:
        return False

    def kbdint_auth_supported(self) -> bool:
        return False

    # asyncssh probes every registered auth method while negotiating. A method left
    # unimplemented raises AttributeError mid-handshake and drops the connection, so
    # each unsupported mechanism has to answer False explicitly.
    def host_based_auth_supported(self) -> bool:
        return False

    def gss_kex_auth_supported(self) -> bool:
        return False

    def gss_mic_auth_supported(self) -> bool:
        return False

    def session_requested(self):
        return True

    def connection_requested(self, dest_host, dest_port, orig_host, orig_port):
        return False

    def server_requested(self, listen_host, listen_port):
        return False

    def unix_connection_requested(self, dest_path):
        return False

    def unix_server_requested(self, listen_path):
        return False


async def _read_bounded_line(reader, *, limit: int, timeout: float, echo=None):
    """Read at most ``limit`` characters while draining an overlong line safely.

    Both CR and LF terminate a line. A terminal in raw mode delivers CR for Enter
    while piped input delivers LF, so accepting only LF left interactive sessions
    unable to submit anything. A CRLF pair now yields one real line plus an empty
    follow-up line, which the caller skips.

    ``echo`` receives each visible keystroke. The honeypot owns the PTY and has no
    line editor, so without this the client sees nothing as it types.
    """
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    parts: list[str] | list[bytes] = []
    over_limit = False
    received_any = False
    is_text = True

    def append_char(char: str | bytes) -> None:
        nonlocal over_limit
        if len(parts) < limit:
            parts.append(char)
        else:
            over_limit = True

    def emit(text: str | bytes) -> None:
        if echo is None:
            return
        echo(text.decode("utf-8", "replace") if isinstance(text, bytes) else text)

    def finish() -> str | bytes:
        if parts:
            return ("" if isinstance(parts[0], str) else b"").join(parts)
        return "" if is_text else b""

    while True:
        remaining = deadline - loop.time()
        if remaining <= 0:
            raise asyncio.TimeoutError
        chunk = await asyncio.wait_for(reader.read(1), timeout=remaining)
        is_text = isinstance(chunk, str)
        if chunk in ("", b""):
            return finish(), over_limit, not received_any
        received_any = True
        char = chunk if isinstance(chunk, str) else chunk.decode("utf-8", "replace")
        if char in ("\n", "\r"):
            emit("\r\n")
            break
        if char in ("\x7f", "\x08"):
            if parts:
                parts.pop()
                emit("\b \b")
            continue
        if char < " " and char != "\t":
            # Drop stray control characters instead of corrupting the command.
            continue
        append_char(chunk)
        emit(chunk)

    return finish(), over_limit, False


def _write_reply(process, text: str) -> None:
    """Write one command's stdout to the client, terminated EXACTLY once.

    The reply is the program's bytes. A program whose output already ends in a newline is
    already terminated — `cat /etc/hostname` prints `web-01\\n` and the next prompt starts on
    the following line. Appending a second CRLF unconditionally put a blank line after every
    command whose output ended with a newline, which no real shell does, and that blank line
    is a fingerprint in its own right.
    """
    if not text:
        return
    wire = text.replace("\n", "\r\n")
    if not wire.endswith("\r\n"):
        wire += "\r\n"
    process.stdout.write(wire)


def _publish_dashboard_event(event_hub, event_type: str, data: dict[str, Any]) -> None:
    """Keep dashboard telemetry best-effort; it must never disrupt an SSH session."""
    if event_hub is None:
        return
    try:
        event_hub.publish(event_type, data)
    except Exception as exc:  # telemetry must not become an input-path failure
        LOG.warning("Dashboard event dropped (%s)", type(exc).__name__)


def _renderer_state(engine) -> dict | None:
    """The live renderer's state for the dashboard, or None when no model is wired.

    Reports the Denial-of-Wallet budget as consumed/available, because that is the
    quantity an attacker can move and the one the Filter/Router exists to bound.
    """
    renderer = getattr(engine, "renderer", None)
    if renderer is None:
        return None
    router = getattr(renderer, "router", None)
    max_calls = getattr(router, "max_calls_per_session",
                        getattr(router, "MAX_CALLS_PER_SESSION", 0)) if router else 0
    cap = max_calls if max_calls > 0 else None   # None = unlimited
    used = router.calls.get(engine.session_id, 0) if router else 0
    return {
        "model": getattr(renderer, "model", "?"),
        "cap": cap,
        "unlimited": cap is None,
        "calls_used": used,
        "rendered_turns": getattr(engine, "rendered_turns", 0),
        "generated_turns": getattr(engine, "generated_turns", 0),
        "generative": bool(getattr(engine, "generative", False)),
    }


def _command_event(turn, remote_ip: str, engine=None) -> dict:
    """The dashboard payload for one processed command. One definition, two callers."""
    payload = {
        "session_id": turn.session_id,
        "turn": turn.index + 1,
        "remote_ip": remote_ip,
        "command": turn.command,
        "response": turn.response,
        "action": turn.action,
        "mode": turn.mode,
        "verdict": turn.verdict,
        "confidence": turn.confidence,
        "candidate_count": turn.candidate_count,
        "top_candidates": turn.top_candidates,
        "uncertainty": turn.uncertainty,
        "survivors": turn.survivors,
        "latency_ms": turn.latency_ms,
        "tactic": turn.tactic,
        "tactic_label": turn.tactic_label,
        "ttp": turn.ttp,
        "ttp_name": turn.ttp_name,
        "deception_applied": turn.deception_applied,
        # Round 6b. WHO chose this turn's deception, and whether it was a fallback. The
        # dashboard renders a badge from these, and Round 7's ablation reads them, so they
        # have to travel with the event -- `LiveTurn` carries them and `as_dict()` publishes
        # them, but this payload is built by hand, and omitting them here meant the badge
        # could never appear: the JS guarded on a field that never arrived.
        "planner": turn.planner,
        "planner_fallback": turn.planner_fallback,
        "policy_rationale": turn.policy_rationale,
        "semantic_used": turn.semantic_used,
        "slm_used": turn.slm_used,
        "llm_used": turn.llm_used,
        # Task 5.2. Which KIND of model reply this was: copy-mode rendering rephrases a
        # reply the host already computed, generative mode composes one for a command
        # the canned surface cannot answer at all. The operator needs to tell them
        # apart, because only the second one is the model inventing text.
        "llm_generated": bool(turn.llm_used and getattr(turn, "llm_generated", False)),
        # Task 5.1/5.2. Session-level renderer state, so the dashboard can show the
        # Denial-of-Wallet budget actually consumed rather than the per-turn flag alone.
        "renderer": _renderer_state(engine),
        # Task 4.17. The session-level judgement travels with every event, because the
        # dashboard's job is to answer "is this hostile?" and the per-command tactic cannot.
        "posture": turn.posture,
        "posture_confidence": turn.posture_confidence,
        "malice": turn.malice,
        "disposition_summary": turn.disposition_summary,
        "disposition_reasons": turn.disposition_reasons,
        "indicators": turn.indicators,
    }
    return payload


def _write_operator_telemetry(process, turn) -> None:
    """Write the defender's reasoning to the CLIENT's terminal — opt-in only.

    Intent is reported FIRST and separately: it is a different KIND of claim from the rest.
    It is the SESSION belief, accumulated over every command so far, not a reading of this
    one command.

    Both lines are terminated. An unterminated line appends the defender's telemetry to the
    command's own output — the leak Task 4.11 had to fix in the Cowrie backend, where it
    produced a false 100% adaptation rate.
    """
    ttp = f"{turn.ttp} {turn.ttp_name}" if turn.ttp else "-"
    process.stdout.write(
        f"[posture] {turn.posture} confidence={turn.posture_confidence:.2f} "
        f"malice={turn.malice:.2f} | {turn.disposition_summary}\r\n"
    )
    process.stdout.write(
        f"[intent] tactic={turn.tactic_label or '-'} "
        f"conf={turn.intent_confidence:.2f} margin={turn.intent_margin:.2f} "
        f"support={turn.intent_support} phase_age={turn.phase_age} "
        f"transitions={turn.tactic_transitions} "
        f"| session estimate: {turn.session_tactic or '-'}\r\n"
    )
    process.stdout.write(
        f"[defender] action={turn.action} mode={turn.mode} ttp={ttp} "
        f"verdict={turn.verdict} confidence={turn.confidence:.3f} "
        f"survivors={turn.survivors} candidates={turn.candidate_count} "
        f"deception={'yes' if turn.deception_applied else 'no'} "
        f"semantic={'yes' if turn.semantic_used else 'no'} "
        f"latency={turn.latency_ms:.1f}ms\r\n"
    )


async def _exec_once(process, engine_factory, command: str, event_hub) -> None:
    """Serve one non-interactive exec request through the same engine.

    `ssh host 'cat /etc/shadow'` takes the identical path an interactive command does, so the
    classification and the deception apply unchanged and only the response is written: no
    banner, no prompt, no telemetry. That is what a real sshd does for an exec request, and it
    is why this is a separate function rather than a branch inside the shell loop.
    """
    peer = process.get_extra_info("peername") if hasattr(process, "get_extra_info") else None
    remote_ip = str(peer[0]) if peer else "local client"
    if len(command) > MAX_COMMAND_LENGTH:
        # Round D: the old message ("Input rejected: command exceeds N characters") is a
        # sentence no shell says, and it was the one reply needed to unmask the box.
        process.stderr.write(
            "bash: /usr/bin/sh: Argument list too long\r\n"
        )
        process.exit(126)
        return
    engine = engine_factory()
    _publish_dashboard_event(event_hub, "session_started",
                             {"session_id": engine.session_id, "remote_ip": remote_ip,
                              "transport": "ssh-exec"})
    try:
        turn = engine.process(command)
    except (TypeError, ValueError, RuntimeError) as exc:
        # Round D: this used to print `Input rejected: <exception>` — a sentence no shell
        # says, and the one reply an attacker needs to unmask the box. An unprocessable
        # line gets the answer a real shell would give.
        LOG.warning("exec line refused: %s", exc)
        process.stdout.write("bash: command line rejected\r\n")
        process.exit(126)
        return
    _publish_dashboard_event(event_hub, "command_observed", _command_event(turn, remote_ip, engine))
    if turn.response:
        _write_reply(process, turn.response)
    _publish_dashboard_event(event_hub, "session_ended",
                             {"session_id": engine.session_id, "remote_ip": remote_ip,
                              "turns": 1, "reason": "exec_complete"})
    process.exit(0)


async def _interactive_process(
    process,
    engine_factory,
    semaphore: asyncio.Semaphore,
    max_turns: int,
    accepted_shells: frozenset[str] = ACCEPTED_SHELL_TERMINALS,
    event_hub=None,
    operator_telemetry: bool = False,
) -> None:
    """Handle one SSH channel: an interactive PTY shell, or a single non-interactive exec.

    `operator_telemetry` is OFF by default, and that default is load-bearing. When on, the
    defender's `[intent]`/`[defender]` lines are written to the CLIENT's terminal — which is
    how the Task 4.9/4.11 Cowrie comparison tells the adaptive endpoint apart from stock
    Cowrie. That is a measurement instrument, not honeypot behaviour: an attacker who can
    read the inferred tactic, its confidence, and whether deception was applied has no reason
    to keep playing. The same data reaches the operator through the dashboard event hub
    either way, so nothing is lost by leaving it off.
    """
    async with semaphore:
        command = getattr(process, "command", None)
        subsystem = getattr(process, "subsystem", None)
        term_type = getattr(process, "term_type", None)

        # A subsystem request (sftp and friends) is the one thing genuinely not served.
        # Answer it the way sshd does, without naming the simulation.
        if subsystem:
            process.stderr.write(f"subsystem request for {subsystem} failed\r\n")
            process.exit(1)
            return

        # `ssh host 'whoami'` is one of the first probes an attacker issues, so it is SERVED
        # rather than refused. Refusing it with a message about a simulation was both a tell
        # and an invitation to keep probing.
        if command:
            await _exec_once(process, engine_factory, command, event_hub)
            return

        # A shell channel is served whether or not a PTY was allocated, and whatever TERM
        # says. Real sshd runs the shell in both cases (without job control when there is no
        # PTY), and the live validation caught this: `ssh -tt ... < file` sends an EMPTY TERM
        # because there is no local terminal, and refusing that produced
        # "PTY allocation request failed on channel 0" — an offline-written check that no real
        # host would ever produce. `term_type` is recorded for the dashboard and not gated on.
        engine: LiveSessionEngine = engine_factory()
        peer = process.get_extra_info("peername") if hasattr(process, "get_extra_info") else None
        remote_ip = str(peer[0]) if peer else "local client"
        _publish_dashboard_event(
            event_hub,
            "session_started",
            {"session_id": engine.session_id, "remote_ip": remote_ip, "transport": "ssh",
             "term_type": term_type or ""},
        )
        # The MOTD a real Ubuntu host prints. The previous banner announced the honeypot.
        process.stdout.write(session_banner(engine.host))
        turns = 0
        while turns < max_turns and not engine.closed:
            process.stdout.write(
                shell_prompt(engine.host.user, engine.host.hostname, engine.host.cwd)
            )
            try:
                raw, over_limit, empty = await _read_bounded_line(
                    process.stdin,
                    limit=MAX_COMMAND_LENGTH,
                    timeout=180.0,
                    echo=process.stdout.write,
                )
            except asyncio.TimeoutError:
                process.stdout.write("Session timed out.\r\n")
                break
            if empty:
                break
            if over_limit:
                # Round D: a shell that cannot build the argument list says so; it does not
                # announce a honeypot's input policy.
                process.stdout.write(
                    "bash: /usr/bin/sh: Argument list too long\r\n"
                )
                continue
            # AsyncSSH returns str when encoding="utf-8" and bytes otherwise.
            line = raw if isinstance(raw, str) else raw.decode("utf-8", errors="replace")
            line = line.rstrip("\r")
            if not line.strip():
                # Blank input, including the LF half of a CRLF pair, just re-prompts.
                continue
            try:
                turn = engine.process(line)
            except (TypeError, ValueError, RuntimeError) as exc:
                # Same fix as the exec path above: never print the exception text. It
                # self-discloses honeypot internals ("a sentence no shell says"), and the
                # interactive path had kept leaking it after Round D hardened _exec_once.
                LOG.warning("interactive line refused: %s", exc)
                process.stdout.write("bash: command line rejected\r\n")
                continue

            _publish_dashboard_event(event_hub, "command_observed",
                                     _command_event(turn, remote_ip, engine))
            if turn.response:
                _write_reply(process, turn.response)
            if operator_telemetry:
                _write_operator_telemetry(process, turn)
            turns += 1
        if turns >= max_turns and not engine.closed:
            process.stdout.write("Demo session turn limit reached.\r\n")
        _publish_dashboard_event(
            event_hub,
            "session_ended",
            {
                "session_id": engine.session_id,
                "remote_ip": remote_ip,
                "turns": turns,
                "reason": "logical_exit" if engine.closed else "client_disconnect_or_limit",
            },
        )
        process.exit(0)


async def start_server_async(
    *,
    bind_host: str = DEFAULT_BIND_HOST,
    port: int = DEFAULT_PORT,
    host_key_path: Path,
    authorized_client_key_path: Path,
    allowed_clients: list[str] | tuple[str, ...] = (),
    allow_private_bind: bool = False,
    processed_dir: Path,
    max_turns: int = 40,
    event_hub=None,
    slm_reasoner=None,
    slm_planner: bool = False,
    planner_reasoner=None,
    operator_telemetry: bool = False,
) -> ServerRuntime:
    """Start an opt-in SSH service; no network listener exists until called.

    `operator_telemetry` defaults to False: the defender's reasoning is published to the
    dashboard and is NOT written to the client's terminal. Turn it on only for a measured
    comparison or an in-band demo — an attacker who can read the inference has nothing left
    to be deceived about.

    TWO INDEPENDENT MODEL ROLES:

    * `slm_reasoner`    — the ADVISORY ranking arm. Blends into the candidate membership.
    * `planner_reasoner`— the DECISION role (`SLMPlanner`): the model picks the deception
                          action. `slm_planner` is the enable switch; `planner_reasoner`
                          defaults to `slm_reasoner`, and passing ONLY `planner_reasoner`
                          gives a planner-only rig (the model decides the deception while
                          the classifier stays purely granular — the clean ablation).
    """
    if not (1 <= port <= 65535):
        raise ValueError("port must be in 1..65535")
    if not (1 <= max_turns <= 200):
        raise ValueError("max_turns must be in 1..200")
    if not host_key_path.is_file():
        raise FileNotFoundError(f"host private key not found: {host_key_path}")
    if not authorized_client_key_path.is_file():
        raise FileNotFoundError(f"authorized client key file not found: {authorized_client_key_path}")

    allowlist = normalize_allowlist(allowed_clients)
    bind_host = validate_bind(
        bind_host,
        allow_private_bind=allow_private_bind,
        allowed_clients=allowlist,
    )
    loopback_bind = ipaddress.ip_address(bind_host).is_loopback
    if loopback_bind and allowlist:
        non_loopback_clients = {
            address for address in allowlist if not ipaddress.ip_address(address).is_loopback
        }
        if non_loopback_clients:
            raise ValueError("loopback bind only accepts loopback clients in the allowlist")

    asyncssh = _require_asyncssh()
    semaphore = asyncio.Semaphore(MAX_SESSIONS)

    import os as _os
    _renderer = None
    if _os.getenv("GNSR_RENDERER", "1") != "0":
        from .renderer import FilterRouter, Renderer as _Renderer
        # GNSR_MAX_LLM_CALLS_PER_SESSION=0 removes the Denial-of-Wallet cap entirely
        # (the operator's choice to make); unset/positive pins the cap to that number.
        try:
            _max_calls = int(_os.getenv("GNSR_MAX_LLM_CALLS_PER_SESSION", "40"))
        except ValueError:
            _max_calls = 40
        _candidate = _Renderer(
            filter_router=FilterRouter(max_calls_per_session=_max_calls))
        if _candidate.is_available():
            _renderer = _candidate
            # Load the model now, on a daemon thread, so the first attacker command
            # does not pay Ollama's model-load on the wire. Generative mode is ON by
            # default (renderer.GENERATIVE_ENABLED), so an unwarmed session's first
            # generative turn would otherwise be ~2.1 s instead of ~350 ms — a
            # uniform, unmistakable latency tell.
            _candidate.warm()

    def engine_factory() -> LiveSessionEngine:
        return LiveSessionEngine.from_artifacts(
            processed_dir, slm=slm_reasoner, renderer=_renderer,
            slm_planner=slm_planner, planner_reasoner=planner_reasoner)

    def process_factory(process):
        return _interactive_process(
            process,
            engine_factory,
            semaphore,
            max_turns,
            ACCEPTED_SHELL_TERMINALS,
            event_hub,
            operator_telemetry,
        )

    def server_factory():
        return _PublicKeyOnlyServer(
            allowlist,
            authorized_client_key_path,
            loopback_bind=loopback_bind,
        )

    server = await asyncssh.create_server(
        server_factory,
        bind_host,
        port,
        server_host_keys=[str(host_key_path)],
        authorized_client_keys=str(authorized_client_key_path),
        server_version=SERVER_VERSION,
        process_factory=process_factory,
        line_editor=False,
        encoding="utf-8",
        sftp_factory=None,
        allow_scp=False,
        agent_forwarding=False,
        x11_forwarding=False,
        errors="replace",
    )
    return ServerRuntime(server=server, bind_host=bind_host, port=port)
