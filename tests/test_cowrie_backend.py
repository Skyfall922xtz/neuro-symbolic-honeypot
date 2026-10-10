"""Task 4.11 — offline tests for the Cowrie GNSR backend.

Cowrie is not installed in this environment, so the base shell class is injected.
That is the point of `build_shell_class` taking `base` as an argument: the
integration logic is testable without a running Cowrie, and only the attribute
swap in `install()` needs the real thing.
"""

from __future__ import annotations

import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.cowrie_backend import build_shell_class, install  # noqa: E402


# --------------------------------------------------------------------------
# fakes
# --------------------------------------------------------------------------
class FakeTerminal:
    def __init__(self) -> None:
        self.written: list[str] = []

    def write(self, data: bytes) -> None:
        self.written.append(data.decode("utf-8"))


class FakeEvents:
    def __init__(self) -> None:
        self.dispatched: list[tuple[str, dict]] = []

    def dispatch(self, name: str, fmt: str, **kwargs) -> None:
        self.dispatched.append((name, kwargs))


class FakeLog:
    def __init__(self) -> None:
        self.failures: list[str] = []

    def failure(self, message: str, **kwargs) -> None:
        self.failures.append(message)


class FakeProtocol:
    def __init__(self) -> None:
        # Cowrie's commands write through protocol.pp, so the fake mirrors that.
        self.terminal = FakeTerminal()
        self.events = FakeEvents()
        self.ended: list[int] = []
        self.hostname = "web-01"

    def end_process(self, code: int) -> None:
        self.ended.append(code)


class FakeBase:
    """Stands in for `cowrie.shell.honeypot.HoneyPotShell`."""

    def __init__(self, protocol, interactive: bool = True, reads_stdin: bool = False) -> None:
        self.protocol = protocol
        self.interactive = interactive
        self.reads_stdin = reads_stdin
        self._log = FakeLog()
        self.prompts = 0
        self.deferred: list[str] = []

    def showPrompt(self) -> None:
        # Mirrors Cowrie, which suppresses the prompt for a non-interactive shell.
        # The backend deliberately delegates this decision rather than duplicating it.
        if not self.interactive:
            return
        self.prompts += 1

    def _reject_oversized(self, line: str) -> bool:
        return len(line) > 512

    def lineReceived(self, line: str) -> None:
        self.deferred.append(line)


def fake_turn(**overrides) -> SimpleNamespace:
    base = dict(
        response="root",
        action="expose_system_inventory",
        mode="explore",
        verdict="ambiguous",
        confidence=0.42,
        possibility=0.71,
        candidate_count=25,
        survivors=19,
        latency_ms=6.3,
        tactic="discovery",
        tactic_label="Discovery",
        session_tactic="discovery",
        intent_confidence=0.31,
        intent_margin=0.12,
        intent_support=4,
        phase_age=3,
        tactic_transitions=0,
        ttp="T1033",
        ttp_name="System Owner/User Discovery",
        deception_applied=True,
        semantic_used=True,
        slm_used=False,
        closed=False,
    )
    base.update(overrides)
    return SimpleNamespace(**base)


class FakeEngine:
    def __init__(self, turns=None, raises: Exception | None = None) -> None:
        self.commands: list[str] = []
        self._turns = list(turns or [])
        self._raises = raises

    def process(self, command: str):
        self.commands.append(command)
        if self._raises is not None:
            raise self._raises
        return self._turns.pop(0) if self._turns else fake_turn()


def make_shell(engine=None, factory=None, **kwargs):
    protocol = FakeProtocol()
    if factory is None:
        factory = lambda: engine  # noqa: E731
    shell_class = build_shell_class(FakeBase, factory, **kwargs)
    return shell_class(protocol), protocol


def output(protocol: FakeProtocol) -> str:
    return "".join(protocol.terminal.written)


# --------------------------------------------------------------------------
# the happy path
# --------------------------------------------------------------------------
def test_a_command_is_answered_from_the_engine() -> None:
    engine = FakeEngine([fake_turn(response="uid=0(root)")])
    shell, proto = make_shell(engine)
    shell.lineReceived("id")
    assert engine.commands == ["id"]
    assert "uid=0(root)" in output(proto)
    assert shell.prompts == 1


def test_the_command_is_stripped_before_classification() -> None:
    engine = FakeEngine()
    shell, _ = make_shell(engine)
    shell.lineReceived("   whoami   ")
    assert engine.commands == ["whoami"]


def test_input_is_logged_the_way_cowrie_logs_it() -> None:
    """What the attacker typed must be recorded even though GNSR answers it."""
    shell, proto = make_shell(FakeEngine())
    shell.lineReceived("cat /etc/shadow")
    assert proto.events.dispatched == [
        ("cowrie.command.input", {"input": "cat /etc/shadow"})
    ]


def test_output_is_passed_through_as_text() -> None:
    """The backend emits `\n`; Cowrie's terminal does the CRLF translation."""
    engine = FakeEngine([fake_turn(response="a\nb")])
    shell, proto = make_shell(engine)
    shell.lineReceived("ls")
    assert "a\nb" in output(proto)
    assert isinstance(proto.terminal.written[0], str)


def test_the_response_is_newline_terminated() -> None:
    """Telemetry must start on its own line, not be glued to the response.

    Without the terminator the attacker sees `Permission denied[intent] tactic=...`,
    and anything that strips the telemetry lines reads a different response per
    session -- which produced a false 100% adaptation rate in the comparison.
    """
    engine = FakeEngine([fake_turn(response="Permission denied")])
    shell, proto = make_shell(engine)
    shell.lineReceived("cat /etc/shadow")
    text = output(proto)
    assert "Permission denied\n" in text
    assert "[intent]" not in text.split("Permission denied")[1].split("\n")[0]


def test_telemetry_reports_intent_and_the_defender_decision() -> None:
    shell, proto = make_shell(FakeEngine([fake_turn()]))
    shell.lineReceived("whoami")
    text = output(proto)
    assert "[intent] tactic=Discovery" in text
    assert "session estimate: discovery" in text
    assert "[defender] action=expose_system_inventory" in text
    assert "ttp=T1033 System Owner/User Discovery" in text
    assert "deception=yes" in text


def test_a_closed_turn_ends_the_session() -> None:
    shell, proto = make_shell(FakeEngine([fake_turn(closed=True)]))
    shell.lineReceived("exit")
    assert proto.ended == [0]
    assert shell.prompts == 0, "no prompt after the session closes"


# --------------------------------------------------------------------------
# degradation — stock Cowrie is always the fallback
# --------------------------------------------------------------------------
def test_a_failing_engine_factory_falls_back_to_stock_cowrie() -> None:
    def broken():
        raise RuntimeError("no artifacts")

    shell, proto = make_shell(factory=broken)
    shell.lineReceived("whoami")
    assert shell.deferred == ["whoami"], "the stock shell handled the line"
    assert output(proto) == ""


def test_the_failing_factory_is_not_retried_on_every_keystroke() -> None:
    calls = {"n": 0}

    def broken():
        calls["n"] += 1
        raise RuntimeError("no artifacts")

    shell, _ = make_shell(factory=broken)
    for _ in range(5):
        shell.lineReceived("whoami")
    assert calls["n"] == 1


def test_an_engine_that_raises_on_a_command_falls_back_for_that_line() -> None:
    shell, proto = make_shell(FakeEngine(raises=ValueError("bad line")))
    shell.lineReceived("whoami")
    assert shell.deferred == ["whoami"]
    assert shell._log.failures, "the failure is logged, not swallowed silently"


def test_an_empty_turn_response_still_prompts() -> None:
    shell, proto = make_shell(FakeEngine([fake_turn(response="")]))
    shell.lineReceived("true")
    assert shell.prompts == 1


# --------------------------------------------------------------------------
# input that must not reach the engine
# --------------------------------------------------------------------------
def test_an_oversized_line_never_reaches_the_engine() -> None:
    engine = FakeEngine()
    shell, proto = make_shell(engine)
    shell.lineReceived("x" * 600)
    assert engine.commands == []
    assert shell.prompts == 1


def test_a_blank_line_never_reaches_the_engine() -> None:
    engine = FakeEngine()
    shell, proto = make_shell(engine)
    shell.lineReceived("   ")
    assert engine.commands == []
    assert shell.prompts == 1


# --------------------------------------------------------------------------
# lifecycle
# --------------------------------------------------------------------------
def test_the_engine_is_created_lazily_not_in_the_constructor() -> None:
    calls = {"n": 0}

    def factory():
        calls["n"] += 1
        return FakeEngine()

    shell, _ = make_shell(factory=factory)
    assert calls["n"] == 0, "no artifacts are loaded for a connection that never types"
    shell.lineReceived("whoami")
    assert calls["n"] == 1


def test_the_turn_limit_ends_the_session() -> None:
    engine = FakeEngine([fake_turn() for _ in range(5)])
    shell, proto = make_shell(engine, max_turns=3)
    for _ in range(3):
        shell.lineReceived("whoami")
    assert proto.ended == [0]
    assert "turn limit" in output(proto).lower()


def test_non_interactive_shells_are_not_given_a_prompt() -> None:
    """Cowrie uses a non-interactive shell for exec channels."""
    protocol = FakeProtocol()
    shell_class = build_shell_class(FakeBase, lambda: FakeEngine())
    shell = shell_class(protocol, interactive=False)
    shell.lineReceived("whoami")
    assert shell.prompts == 0


# --------------------------------------------------------------------------
# install()
# --------------------------------------------------------------------------
def test_install_raises_when_cowrie_is_absent() -> None:
    """Silently doing nothing would let an operator believe it was adaptive."""
    pytest.importorskip  # noqa: B018 - keep the import meaningful
    try:
        import cowrie  # noqa: F401
    except ImportError:
        with pytest.raises(RuntimeError, match="Cowrie is not importable"):
            install(Path("/tmp"))
    else:  # pragma: no cover - only when cowrie happens to be installed
        pytest.skip("cowrie is importable here; the failure path cannot be exercised")
