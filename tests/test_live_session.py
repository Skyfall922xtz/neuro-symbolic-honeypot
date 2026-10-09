"""Tests for the contained, non-executing live-session engine."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.common.paths import PROCESSED_DIR  # noqa: E402
from gnsr.honeypot.live_session import LiveSessionEngine, VirtualHost  # noqa: E402


@pytest.fixture(scope="module")
def engine() -> LiveSessionEngine:
    return LiveSessionEngine.from_artifacts(PROCESSED_DIR, session_id="test-live")


def test_pipeline_classifies_and_returns_fake_terminal_response(engine) -> None:
    turn = engine.process("whoami")
    assert turn.session_id == "test-live"
    assert turn.index == 0
    assert turn.command == "whoami"
    assert turn.response == "root"
    assert turn.verdict in {"certain", "ambiguous", "unknown"}
    assert turn.action
    assert turn.latency_ms >= 0
    assert engine.host.history == ["whoami"]


def test_response_action_changes_only_virtual_host_state() -> None:
    host = VirtualHost()
    assert "shadow" not in host.run("ls /etc")
    host.apply_action("expose_credential_store")
    assert "shadow" in host.run("ls /etc")
    assert "synthetic-hash-not-usable" in host.run("cat /etc/shadow")


def test_commands_are_data_not_shell_execution() -> None:
    host = VirtualHost()
    result = host.run("whoami; touch /tmp/gnsr-live-marker")
    assert result.startswith("bash: whoami;: command not found")
    assert host.run("cat /tmp/gnsr-live-marker").endswith("No such file or directory")


def test_fake_file_operations_do_not_modify_any_files() -> None:
    host = VirtualHost()
    assert "no filesystem was changed" in host.run("touch /tmp/marker")
    assert "/tmp/marker" not in host.run("ls /tmp")


def test_input_is_bounded_to_one_line(engine) -> None:
    with pytest.raises(ValueError, match="512 characters"):
        engine.process("x" * 513)
    with pytest.raises(ValueError, match="control characters"):
        engine.process("whoami\x1b[2J")
    with pytest.raises(ValueError, match="must not be empty"):
        engine.process("   ")


def test_exit_closes_only_the_logical_session(engine) -> None:
    turn = engine.process("exit")
    assert turn.closed is True
    assert engine.closed is True
    with pytest.raises(RuntimeError, match="session is closed"):
        engine.process("whoami")
