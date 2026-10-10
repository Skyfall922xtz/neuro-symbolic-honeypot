"""Optional AsyncSSH transport for the non-executing virtual honeypot.

Safety posture:
- The transport is opt-in and has no import-time socket or filesystem side effects.
- The default listener is loopback-only; non-loopback binds require explicit opt-in.
- Non-loopback clients must match an explicit IPv4 allowlist.
- Authentication is public-key-only, using the configured authorized-keys file.
- Only an interactive PTY shell is emulated; exec, subsystems, and forwarding are denied.
- No external command, process, host path, real filesystem, or real network action is run.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .live_session import LiveSessionEngine, MAX_COMMAND_LENGTH

LOG = logging.getLogger(__name__)
DEFAULT_BIND_HOST = "127.0.0.1"
DEFAULT_PORT = 2222
MAX_SESSIONS = 2
ACCEPTED_SHELL_TERMINALS = frozenset({"xterm", "xterm-256color", "vt100"})
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")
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
        if not self.peer_allowed or username != "honeypot":
            if self.conn:
                self.conn.close()
        elif self.conn:
            self.conn.set_authorized_keys(str(self.authorized_client_key_path))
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


def _publish_dashboard_event(event_hub, event_type: str, data: dict[str, Any]) -> None:
    """Keep dashboard telemetry best-effort; it must never disrupt an SSH session."""
    if event_hub is None:
        return
    try:
        event_hub.publish(event_type, data)
    except Exception as exc:  # telemetry must not become an input-path failure
        LOG.warning("Dashboard event dropped (%s)", type(exc).__name__)


async def _interactive_process(
    process,
    engine_factory,
    semaphore: asyncio.Semaphore,
    max_turns: int,
    accepted_shells: frozenset[str] = ACCEPTED_SHELL_TERMINALS,
    event_hub=None,
) -> None:
    """Handle an SSH shell channel as independent lines of synthetic input."""
    async with semaphore:
        command = getattr(process, "command", None)
        subsystem = getattr(process, "subsystem", None)
        term_type = getattr(process, "term_type", None)
        if command or subsystem or term_type not in accepted_shells:
            process.stderr.write("Only an interactive simulated PTY shell is supported.\r\n")
            process.exit(1)
            return

        engine: LiveSessionEngine = engine_factory()
        peer = process.get_extra_info("peername") if hasattr(process, "get_extra_info") else None
        remote_ip = str(peer[0]) if peer else "local client"
        _publish_dashboard_event(
            event_hub,
            "session_started",
            {"session_id": engine.session_id, "remote_ip": remote_ip, "transport": "ssh"},
        )
        process.stdout.write("GN-SR isolated simulated honeypot\r\n")
        process.stdout.write(
            "Granular (rough/fuzzy) + semantic + ATT&CK KG. SLM ranking is offline.\r\n"
        )
        process.stdout.write("No command runs on the host. Type help for commands.\r\n")
        turns = 0
        while turns < max_turns and not engine.closed:
            process.stdout.write(f"{engine.host.user}@{engine.host.hostname}:{engine.host.cwd}$ ")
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
                process.stdout.write(
                    f"Input rejected: command exceeds {MAX_COMMAND_LENGTH} characters\r\n"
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
                process.stdout.write(f"Input rejected: {exc}\r\n")
                continue

            _publish_dashboard_event(
                event_hub,
                "command_observed",
                {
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
                    "semantic_used": turn.semantic_used,
                    "slm_used": turn.slm_used,
                },
            )
            if turn.response:
                process.stdout.write(turn.response.replace("\n", "\r\n") + "\r\n")
            ttp = f"{turn.ttp} {turn.ttp_name}" if turn.ttp else "-"
            # Intent is reported FIRST and separately: it is a different KIND of claim from
            # the rest. It is the SESSION belief, accumulated over every command so far, not
            # a reading of this one command. `this command alone` sits beside it so the
            # operator can see exactly when a single command would have misled them.
            process.stdout.write(
                f"[intent] tactic={turn.tactic_label or '-'} "
                f"conf={turn.intent_confidence:.2f} margin={turn.intent_margin:.2f} "
                f"support={turn.intent_support} phase_age={turn.phase_age} "
                f"transitions={turn.tactic_transitions} "
                f"| session estimate: {turn.session_tactic or '-'}"
            )
            process.stdout.write(
                f"[defender] action={turn.action} mode={turn.mode} ttp={ttp} "
                f"verdict={turn.verdict} confidence={turn.confidence:.3f} "
                f"survivors={turn.survivors} candidates={turn.candidate_count} "
                f"deception={'yes' if turn.deception_applied else 'no'} "
                f"semantic={'yes' if turn.semantic_used else 'no'} "
                f"latency={turn.latency_ms:.1f}ms\r\n"
            )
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
) -> ServerRuntime:
    """Start an opt-in SSH service; no network listener exists until called."""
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

    def engine_factory() -> LiveSessionEngine:
        return LiveSessionEngine.from_artifacts(processed_dir, slm=slm_reasoner)

    def process_factory(process):
        return _interactive_process(
            process,
            engine_factory,
            semaphore,
            max_turns,
            ACCEPTED_SHELL_TERMINALS,
            event_hub,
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
