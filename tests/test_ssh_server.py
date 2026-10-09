"""Offline safety tests for the optional SSH transport adapter."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.dashboard import EventHub  # noqa: E402
from gnsr.honeypot.ssh_server import (  # noqa: E402
    ACCEPTED_SHELL_TERMINALS,
    _PublicKeyOnlyServer,
    _interactive_process,
    _read_bounded_line,
    normalize_allowlist,
    validate_bind,
)


@pytest.mark.parametrize("host", ["127.0.0.1", "127.23.4.5"])
def test_loopback_bind_is_allowed_without_private_opt_in(host: str) -> None:
    assert validate_bind(host, allow_private_bind=False, allowed_clients=set()) == host


def test_private_bind_requires_opt_in_and_allowlist() -> None:
    with pytest.raises(ValueError, match="explicit private-bind opt-in"):
        validate_bind("172.28.64.1", allow_private_bind=False, allowed_clients={"172.28.64.10"})
    with pytest.raises(ValueError, match="at least one allowed client"):
        validate_bind("172.28.64.1", allow_private_bind=True, allowed_clients=set())
    assert validate_bind(
        "172.28.64.1", allow_private_bind=True, allowed_clients={"172.28.64.10"}
    ) == "172.28.64.1"


@pytest.mark.parametrize("host", ["0.0.0.0", "8.8.8.8", "169.254.10.1", "::1"])
def test_bind_rejects_wildcard_public_link_local_and_ipv6(host: str) -> None:
    with pytest.raises(ValueError):
        validate_bind(host, allow_private_bind=True, allowed_clients={"172.28.64.10"})


def test_allowlist_normalizes_only_loopback_and_rfc1918_ipv4() -> None:
    assert normalize_allowlist(["127.0.0.1", "172.28.64.10", "172.28.64.10"]) == {
        "127.0.0.1",
        "172.28.64.10",
    }
    for address in ("0.0.0.0", "8.8.8.8", "169.254.1.2", "224.0.0.1", "::1"):
        with pytest.raises(ValueError):
            normalize_allowlist([address])


class FakeConnection:
    def __init__(self, peer: str) -> None:
        self.peer = peer
        self.closed = False
        self.authorized_keys = None

    def get_extra_info(self, name: str):
        return (self.peer, 12345) if name == "peername" else None

    def set_authorized_keys(self, keys) -> None:
        self.authorized_keys = keys

    def close(self) -> None:
        self.closed = True


def test_loopback_protocol_allows_local_peer_but_still_requires_key_auth() -> None:
    conn = FakeConnection("127.0.0.1")
    protocol = _PublicKeyOnlyServer(set(), Path("client.pub"), loopback_bind=True)
    protocol.connection_made(conn)
    assert protocol.peer_allowed
    assert protocol.begin_auth("honeypot") is True
    assert conn.authorized_keys == str(Path("client.pub"))
    assert protocol.begin_auth("other-user") is True
    assert conn.closed
    assert protocol.public_key_auth_supported() is True
    assert protocol.password_auth_supported() is False
    assert protocol.kbdint_auth_supported() is False


def test_private_protocol_rejects_non_allowlisted_peer() -> None:
    conn = FakeConnection("172.28.64.11")
    protocol = _PublicKeyOnlyServer(
        {"172.28.64.10"}, Path("client.pub"), loopback_bind=False
    )
    protocol.connection_made(conn)
    assert not protocol.peer_allowed
    assert conn.closed
    assert protocol.begin_auth("honeypot") is True


class FakeReader:
    def __init__(self, data: str | bytes) -> None:
        self.data = data

    async def read(self, size: int = -1):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk


@pytest.mark.parametrize(
    ("data", "expected"),
    [("whoami\r\n", "whoami"), (b"whoami\r\n", b"whoami")],
)
def test_bounded_line_reader_supports_text_and_bytes(data, expected) -> None:
    result, over_limit, empty = asyncio.run(_read_bounded_line(FakeReader(data), limit=10, timeout=1))
    assert result == expected
    assert not over_limit
    assert not empty


def test_bounded_line_reader_drains_long_line_before_returning() -> None:
    result, over_limit, empty = asyncio.run(
        _read_bounded_line(FakeReader("x" * 20 + "\nnext\n"), limit=8, timeout=1)
    )
    assert result == "x" * 8
    assert over_limit
    assert not empty


class FakeEngine:
    def __init__(self) -> None:
        self.session_id = "fake-session"
        self.host = SimpleNamespace(user="root", hostname="web-01", cwd="/root")
        self.closed = False
        self.commands: list[str] = []

    def process(self, command: str):
        self.commands.append(command)
        return SimpleNamespace(
            session_id=self.session_id,
            index=len(self.commands) - 1,
            command=command,
            top_candidates=[],
            uncertainty=0.0,
            response="root",
            action="observe",
            mode="baseline",
            verdict="unknown",
            confidence=0.0,
            candidate_count=0,
            survivors=0,
            latency_ms=0.1,
        )


class FakeStream:
    def __init__(self, data: str = "") -> None:
        self.data = data
        self.writes: list[str] = []

    def write(self, value: str) -> None:
        self.writes.append(value)


class FakeProcess:
    def __init__(self, data: str, *, command=None, subsystem=None, term_type="xterm") -> None:
        self.stdin = FakeReader(data)
        self.stdout = FakeStream()
        self.stderr = FakeStream()
        self.command = command
        self.subsystem = subsystem
        self.term_type = term_type
        self.exit_status = None

    def exit(self, status: int) -> None:
        self.exit_status = status


@pytest.mark.parametrize("bad_request", [{"command": "whoami"}, {"subsystem": "sftp"}, {"term_type": None}])
def test_interactive_handler_rejects_exec_subsystem_and_non_pty(bad_request) -> None:
    process = FakeProcess("whoami\n", **bad_request)
    factory_calls = []
    asyncio.run(
        _interactive_process(
            process,
            lambda: factory_calls.append(True),
            asyncio.Semaphore(1),
            5,
        )
    )
    assert process.exit_status == 1
    assert process.stderr.writes
    assert not factory_calls


def test_interactive_handler_publishes_real_time_dashboard_events() -> None:
    process = FakeProcess("whoami\r\n", term_type=next(iter(ACCEPTED_SHELL_TERMINALS)))
    engine = FakeEngine()
    hub = EventHub()
    asyncio.run(_interactive_process(process, lambda: engine, asyncio.Semaphore(1), 5, event_hub=hub))
    output = "".join(process.stdout.writes)
    event_types = [event.type for event in hub.history]
    assert engine.commands == ["whoami"]
    assert event_types == ["session_started", "command_observed", "session_ended"]
    assert hub.history[1].data["command"] == "whoami"
    assert hub.history[1].data["response"] == "root"
    assert "root" in output
    assert "[defender] action=observe" in output
    assert process.exit_status == 0


def test_interactive_handler_rejects_overlong_line_without_pipeline_call() -> None:
    process = FakeProcess("x" * 600 + "\nwhoami\n")
    engine = FakeEngine()
    asyncio.run(_interactive_process(process, lambda: engine, asyncio.Semaphore(1), 5))
    assert engine.commands == ["whoami"]
    assert "command exceeds 512 characters" in "".join(process.stdout.writes)
