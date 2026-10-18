"""Offline safety tests for the optional SSH transport adapter."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
import asyncssh

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.honeypot.dashboard import EventHub  # noqa: E402
from gnsr.honeypot.live_session import LiveTurn  # noqa: E402
from gnsr.honeypot.ssh_server import (  # noqa: E402
    ACCEPTED_SHELL_TERMINALS,
    _PublicKeyOnlyServer,
    _interactive_process,
    _read_bounded_line,
    normalize_allowlist,
    session_banner,
    shell_prompt,
    start_server_async,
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
    # A wrong username must NOT be answered differently from a right username with a wrong
    # key: closing here was a username-enumeration oracle. The connection stays open and the
    # key list is emptied, so key auth fails with the same shape as a rejected key.
    assert protocol.begin_auth("other-user") is True
    assert not conn.closed
    assert conn.authorized_keys == []
    assert protocol.public_key_auth_supported() is True
    assert protocol.password_auth_supported() is False
    assert protocol.kbdint_auth_supported() is False


class StrictConnection(FakeConnection):
    """A fake that still routes the key list through asyncssh's real parser.

    `FakeConnection` records whatever it is handed, so it cannot see that `""` is not a valid
    key set: asyncssh treats a `str` as a PATH, resolves `""` to '.', and raises inside the
    handshake. That failure is invisible to a recording fake and is exactly the kind of thing
    a mock erases, so this one delegates the parse.
    """

    def set_authorized_keys(self, keys) -> None:
        asyncssh.read_authorized_keys(keys)
        super().set_authorized_keys(keys)


def test_a_wrong_username_hands_asyncssh_a_parseable_key_list() -> None:
    """The wrong-username branch must survive asyncssh's parser, not just a mock.

    Passing `""` raised PermissionError inside `begin_auth` on a real handshake, so the
    connection died with `ConnectionLost` plus a traceback — a louder, more distinctive
    failure than the enumeration oracle it was meant to close. An empty LIST is an empty key
    set and fails auth the same way a rejected key does.
    """
    conn = StrictConnection("127.0.0.1")
    protocol = _PublicKeyOnlyServer(set(), Path("client.pub"), loopback_bind=True)
    protocol.connection_made(conn)
    assert protocol.begin_auth("other-user") is True       # must not raise
    assert not conn.closed
    assert conn.authorized_keys == []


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


def test_bounded_line_reader_treats_carriage_return_as_enter() -> None:
    """A raw-mode terminal delivers CR for Enter; accepting only LF hangs it.

    Regression: an interactive client could type forever and never submit a line.
    """
    result, over_limit, empty = asyncio.run(
        _read_bounded_line(FakeReader("whoami\r"), limit=32, timeout=1)
    )
    assert result == "whoami"
    assert not over_limit
    assert not empty


def test_bounded_line_reader_echoes_keystrokes_and_edits_backspace() -> None:
    echoed: list[str] = []
    result, _, _ = asyncio.run(
        _read_bounded_line(FakeReader("whoamix\x7f\r"), limit=32, timeout=1, echo=echoed.append)
    )
    assert result == "whoami"
    assert "".join(echoed) == "whoamix\b \b\r\n"


def test_interactive_handler_skips_blank_lines_and_echoes_input() -> None:
    process = FakeProcess("whoami\r\n\r\nid\r\n")
    engine = FakeEngine()
    asyncio.run(_interactive_process(process, lambda: engine, asyncio.Semaphore(1), 5))
    assert engine.commands == ["whoami", "id"]
    assert "whoami" in "".join(process.stdout.writes)


class FakeEngine:
    def __init__(self) -> None:
        self.session_id = "fake-session"
        self.host = SimpleNamespace(user="root", hostname="web-01", cwd="/root")
        self.closed = False
        self.commands: list[str] = []

    def process(self, command: str):
        self.commands.append(command)
        # A REAL LiveTurn, not a SimpleNamespace. Task 4.17 added disposition fields and the
        # hand-built namespace silently lost them, breaking seven unrelated transport tests.
        # Constructing the real dataclass means the fake cannot drift from the type again.
        return LiveTurn(
            session_id=self.session_id,
            index=len(self.commands) - 1,
            command=command,
            response="root",
            action="observe",
            mode="baseline",
            verdict="unknown",
            confidence=0.0,
            candidate_count=0,
            top_candidates=[],
            uncertainty=0.0,
            survivors=0,
            latency_ms=0.1,
            posture="benign",
            posture_confidence=0.5,
            malice=0.1,
            disposition_summary="BENIGN (0.50) — system reconnaissance",
            disposition_reasons=["system reconnaissance"],
            indicators=[{"name": "recon", "count": 1}],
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


@pytest.mark.parametrize("bad_request", [{"subsystem": "sftp"}])
def test_interactive_handler_rejects_subsystems(bad_request) -> None:
    """A subsystem request is the ONE thing genuinely refused, and it is not named as a decoy.

    Task 4.16: an EXEC request (`ssh host 'whoami'`) used to be refused here, with a message
    that mentioned a simulation — simultaneously a tell and an invitation to keep probing. It
    is now served (see the exec tests below).
    """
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
    assert "simulated" not in "".join(process.stderr.writes).lower()
    assert not factory_calls


def test_a_shell_without_a_pty_is_still_served() -> None:
    """Real sshd runs the shell whether or not a PTY was allocated.

    The live validation caught this: `ssh -tt ... < file` sends an EMPTY TERM because there is
    no local terminal, and an offline-written check that rejected it produced
    "PTY allocation request failed on channel 0" — a reply no real host produces.
    """
    process = FakeProcess("whoami\r\n", term_type=None)
    engine = FakeEngine()
    asyncio.run(_interactive_process(process, lambda: engine, asyncio.Semaphore(1), 5))
    assert engine.commands == ["whoami"]
    assert "root" in "".join(process.stdout.writes)


def test_exec_request_is_served_not_refused() -> None:
    """`ssh host 'whoami'` must RUN. Refusing it was a tell and an invitation to probe."""
    process = FakeProcess("", command="whoami")
    engine = FakeEngine()
    hub = EventHub()
    asyncio.run(_interactive_process(process, lambda: engine, asyncio.Semaphore(1), 5,
                                     event_hub=hub))
    output = "".join(process.stdout.writes)
    assert engine.commands == ["whoami"]
    assert "root" in output
    assert process.exit_status == 0
    # An exec request gets no banner and no prompt — that is what a real sshd does.
    assert "Welcome to Ubuntu" not in output
    assert "root@web-01" not in output
    assert "[defender]" not in output
    assert [event.type for event in hub.history] == [
        "session_started", "command_observed", "session_ended"]


def test_the_prompt_matches_bash() -> None:
    """`\\u@\\h:\\w\\$` — `#` for root, and `~` for $HOME. Both were wrong before Task 4.16."""
    assert shell_prompt("root", "web-01", "/root") == "root@web-01:~# "
    assert shell_prompt("root", "web-01", "/etc") == "root@web-01:/etc# "
    assert shell_prompt("deploy", "web-01", "/home/deploy") == "deploy@web-01:~$ "
    assert shell_prompt("deploy", "web-01", "/home/deploy/app") == "deploy@web-01:~/app$ "


def test_the_session_banner_is_a_real_ubuntu_motd() -> None:
    """The old banner named the project, said 'simulated', and admitted no command runs."""
    banner = session_banner(SimpleNamespace(hostname="web-01"))
    assert banner.startswith("Welcome to Ubuntu 22.04.4 LTS")
    assert "GN-SR" not in banner
    assert "simulated" not in banner.lower()
    assert "No command runs on the host" not in banner


def test_defender_telemetry_is_not_written_to_the_client_by_default() -> None:
    """The attacker must never see the inference. This default is the point, not a detail."""
    process = FakeProcess("whoami\r\n", term_type="xterm")
    asyncio.run(_interactive_process(process, FakeEngine, asyncio.Semaphore(1), 5))
    output = "".join(process.stdout.writes)
    assert "[defender]" not in output
    assert "[intent]" not in output
    assert "root" in output          # the fake shell still answers


def test_operator_telemetry_is_opt_in_and_terminated() -> None:
    """When explicitly enabled the lines must be SEPARATE, never merged into the response.

    An unterminated `[intent]` line is the leak Task 4.11 had to fix in the Cowrie backend,
    where it produced a false 100% adaptation rate.
    """
    process = FakeProcess("whoami\r\n", term_type="xterm")
    asyncio.run(_interactive_process(process, FakeEngine, asyncio.Semaphore(1), 5,
                                     operator_telemetry=True))
    output = "".join(process.stdout.writes)
    assert "[defender] action=observe" in output
    assert "[intent] tactic=" in output
    response_lines = [ln for ln in output.splitlines() if ln.strip() == "root"]
    assert response_lines, "the fake response must be its own line"
    for line in output.splitlines():
        if line.strip() == "root":
            assert "[intent]" not in line and "[defender]" not in line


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
    # The operator gets the reasoning through the HUB; the client must not get it at all.
    assert hub.history[1].data["action"] == "observe"
    assert "[defender]" not in output
    assert process.exit_status == 0


def test_interactive_handler_rejects_overlong_line_without_pipeline_call() -> None:
    """An over-long line is answered, never classified — and answered plausibly.

    Round D raised the cap to a realistic 8192 and changed the reply: the old
    "command exceeds 512 characters" is a honeypot's sentence, not a shell's.
    """
    from gnsr.honeypot.live_session import MAX_COMMAND_LENGTH

    process = FakeProcess("x" * (MAX_COMMAND_LENGTH + 1) + "\nwhoami\n")
    engine = FakeEngine()
    asyncio.run(_interactive_process(process, lambda: engine, asyncio.Semaphore(1), 5))
    assert engine.commands == ["whoami"]
    assert "Argument list too long" in "".join(process.stdout.writes)


def _free_loopback_port() -> int:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _write_key_material(tmp_path: Path):
    """Generate a host key plus one authorized client key via asyncssh itself."""
    asyncssh = pytest.importorskip("asyncssh")
    host_key = asyncssh.generate_private_key("ssh-ed25519")
    client_key = asyncssh.generate_private_key("ssh-ed25519")
    host_key_path = tmp_path / "host_key"
    host_key_path.write_bytes(host_key.export_private_key())
    authorized_path = tmp_path / "authorized_keys"
    authorized_path.write_bytes(client_key.export_public_key())
    return host_key_path, authorized_path, client_key


def test_real_server_accepts_a_shell_session_end_to_end(tmp_path: Path) -> None:
    """Regression: exercise a real session, not merely the handshake.

    asyncssh invokes ``auth_completed`` immediately after a successful login and a
    range of other callbacks afterwards. A duck-typed server class lacking those
    methods authenticated the user and then dropped the connection, so a
    handshake-only test still passed while every real session died. This test also
    pins that ``create_server`` accepts the arguments we pass it.
    """
    asyncssh = pytest.importorskip("asyncssh")
    host_key_path, authorized_path, client_key = _write_key_material(tmp_path)
    port = _free_loopback_port()

    async def scenario() -> str:
        runtime = await start_server_async(
            bind_host="127.0.0.1",
            port=port,
            host_key_path=host_key_path,
            authorized_client_key_path=authorized_path,
            processed_dir=PROCESSED_DIR,
            max_turns=2,
        )
        try:
            async with asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="honeypot",
                client_keys=[client_key],
                known_hosts=None,
            ) as connection:
                process = await connection.create_process(term_type="xterm", encoding="utf-8")
                await asyncio.sleep(0.3)
                process.stdin.write("whoami\n")

                collected = ""
                loop = asyncio.get_running_loop()
                deadline = loop.time() + 20
                while loop.time() < deadline and collected.count("root@web-01") < 2:
                    try:
                        chunk = await asyncio.wait_for(process.stdout.read(4096), timeout=1.0)
                    except asyncio.TimeoutError:
                        continue
                    if not chunk:
                        break
                    collected += chunk
                process.close()
                return collected
        finally:
            await runtime.close()

    output = asyncio.run(scenario())
    assert "Welcome to Ubuntu 22.04.4 LTS" in output
    assert "GN-SR" not in output
    assert "simulated" not in output.lower()
    assert "root@web-01:~# " in output
    # Nothing about the defender's reasoning may reach the client by default.
    assert "[defender]" not in output
    assert "[intent]" not in output


def test_real_server_rejects_unauthorized_key_and_wrong_username(tmp_path: Path) -> None:
    asyncssh = pytest.importorskip("asyncssh")
    host_key_path, authorized_path, _ = _write_key_material(tmp_path)
    stranger_key = asyncssh.generate_private_key("ssh-ed25519")
    port = _free_loopback_port()

    async def scenario() -> list[str]:
        runtime = await start_server_async(
            bind_host="127.0.0.1",
            port=port,
            host_key_path=host_key_path,
            authorized_client_key_path=authorized_path,
            processed_dir=tmp_path,
            max_turns=1,
        )
        failures: list[str] = []
        try:
            for label, kwargs in (
                ("unauthorized key", {"client_keys": [stranger_key]}),
                ("wrong username", {"client_keys": [stranger_key]}),
            ):
                try:
                    await asyncssh.connect(
                        "127.0.0.1",
                        port=port,
                        username="honeypot" if label == "unauthorized key" else "root",
                        known_hosts=None,
                        **kwargs,
                    )
                except (asyncssh.Error, OSError):
                    # The server drops disallowed peers by closing the connection,
                    # so the client observes a disconnect rather than an auth failure.
                    failures.append(label)
        finally:
            await runtime.close()
        return failures

    assert asyncio.run(scenario()) == ["unauthorized key", "wrong username"]


# --- P1 renderer telemetry (Task 5.1 / 5.2) -----------------------------------

def _turn(**kw) -> LiveTurn:
    base = dict(session_id="s1", index=0, command="whoami", response="root",
                action="observe", mode="baseline", verdict="certain", confidence=1.0,
                candidate_count=1, top_candidates=[], uncertainty=0.0, survivors=0,
                latency_ms=1.0)
    base.update(kw)
    return LiveTurn(**base)


def test_command_event_reports_renderer_state_and_generated_flag() -> None:
    from gnsr.honeypot.ssh_server import _command_event, _renderer_state

    class _Router:
        MAX_CALLS_PER_SESSION = 40
        calls = {"s1": 7}

    class _Engine:
        session_id = "s1"
        renderer = SimpleNamespace(model="m", router=_Router())
        rendered_turns = 3
        generated_turns = 1
        generative = True

    ev = _command_event(_turn(llm_used=True, llm_generated=True), "10.0.0.9",
                        engine=_Engine())
    assert ev["llm_used"] is True
    assert ev["llm_generated"] is True
    assert ev["renderer"] == {"model": "m", "cap": 40, "unlimited": False,
                              "calls_used": 7,
                              "rendered_turns": 3, "generated_turns": 1,
                              "generative": True}


def test_command_event_distinguishes_copy_rendering_from_generation() -> None:
    """Copy mode phrases a reply the host computed; generative mode composes one.

    The operator must be able to tell them apart, because only the second is the
    model inventing text — so the flag is asserted in both directions.
    """
    from gnsr.honeypot.ssh_server import _command_event

    class _Engine:
        session_id = "s1"
        renderer = SimpleNamespace(model="m", router=SimpleNamespace(
            MAX_CALLS_PER_SESSION=40, calls={}))

    engine = _Engine()
    engine.rendered_turns = engine.generated_turns = 0
    engine.generative = False
    copied = _command_event(_turn(llm_used=True, llm_generated=False), "10.0.0.9",
                            engine=engine)
    generated = _command_event(_turn(llm_used=True, llm_generated=True), "10.0.0.9",
                               engine=engine)
    assert copied["llm_used"] is True and copied["llm_generated"] is False
    assert generated["llm_generated"] is True


def test_command_event_omits_renderer_when_none_is_wired() -> None:
    from gnsr.honeypot.ssh_server import _command_event

    class _Engine:
        session_id = "s1"
        renderer = None

    ev = _command_event(_turn(), "10.0.0.9", engine=_Engine())
    assert ev["llm_used"] is False and ev["llm_generated"] is False
    assert ev.get("renderer") is None


def test_renderer_state_reports_unlimited_honestly() -> None:
    """max_calls_per_session=0 must surface as cap=None + unlimited=True, not as
    a 0-cap that would render as '0/0 calls' on the dashboard."""
    from types import SimpleNamespace
    from gnsr.honeypot.ssh_server import _command_event, _renderer_state

    class _Router:
        max_calls_per_session = 0
        calls = {"s1": 57}

    class _Engine:
        session_id = "s1"
        renderer = SimpleNamespace(model="m", router=_Router())
        rendered_turns = 0
        generated_turns = 0
        generative = True

    state = _renderer_state(_Engine())
    assert state["unlimited"] is True
    assert state["cap"] is None
    assert state["calls_used"] == 57
    # and it flows into the command event unchanged
    ev = _command_event(_turn(), "10.0.0.9", engine=_Engine())
    assert ev["renderer"]["unlimited"] is True
