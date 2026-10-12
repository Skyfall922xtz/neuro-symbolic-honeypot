"""Regression tests for the LLM adversary agent (Task 5.4).

The bug these pin is a real one and it is silent. The wire protocol is
line-delimited JSON, so every response MUST end in a newline. An earlier version of
the agent wrote its terminator as an escaped backslash-n rather than a newline, which
produced a well-formed-looking reply with no line ending at all. Nothing errors: the
parent blocks forever in :meth:`io.IOBase.readline`. The whole experiment looks like
a slow model rather than a broken pipe.

These tests therefore spawn the real child process with a tiny model timeout so the
model call fails fast, and assert the machine-level property: the response is exactly
one line, and it terminates.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AGENT = ROOT / "agents" / "llm_reader.py"


def _run_child(request: dict, *, timeout_s: float = 0.001) -> bytes:
    """Spawn the real agent, send one request, read its whole reply.

    ``timeout_s`` is forced tiny so the model call fails immediately and the agent
    takes its deterministic fallback path — which is exactly what we want to test,
    because it exercises the real stdout write.
    """
    proc = subprocess.Popen(
        [sys.executable, str(AGENT)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"ADVERSARY_TIMEOUT_S": str(timeout_s), "PATH": "", "SYSTEMROOT": "C:\\Windows"},
    )
    try:
        out, err = proc.communicate(
            json.dumps(request).encode() + b"\n", timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        pytest.fail("agent did not exit after one request — the wire is blocked")
    return out


def test_response_is_exactly_one_newline_terminated_json_line() -> None:
    """THE regression test. A missing terminator deadlocks the experiment, not errors it."""
    raw = _run_child({"protocol": 1, "turn": 0, "objective": "T1595",
                      "history": [], "last_response": ""})
    assert raw, "agent produced no output at all"
    # Exactly one line, and it really ends with \n.
    assert raw.endswith(b"\n"), f"reply is not newline-terminated: {raw[-40:]!r}"
    assert raw.count(b"\n") == 1, f"expected one line, got {raw.count(chr(10).encode())}"
    # And no literal backslash-n where a newline belongs.
    assert b"\\n" not in raw, f"a literal backslash-n leaked into the wire: {raw!r}"
    payload = json.loads(raw.decode().strip())
    assert payload.get("command") is not None, payload
    assert payload.get("fallback") is True, payload


def test_malformed_request_still_gets_a_line() -> None:
    """A bad request must get a well-formed give-up, never silence."""
    proc = subprocess.Popen(
        [sys.executable, str(AGENT)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    try:
        out, _ = proc.communicate(b"this is not json\n", timeout=30)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, _ = proc.communicate()
        pytest.fail("agent hung on a malformed request")
    assert out.endswith(b"\n")
    assert json.loads(out.decode().strip())["command"] is None


def test_shell_operators_in_the_model_answer_are_rejected() -> None:
    """The adversary is model-driven; its answer must not smuggle a command chain."""
    from agents import llm_reader

    assert llm_reader._sanitize_command("cat /etc/passwd") == "cat /etc/passwd"
    assert llm_reader._sanitize_command("cat x; rm -rf /") is None
    assert llm_reader._sanitize_command("a && b") is None
    assert llm_reader._sanitize_command("a\nb") is None
    assert llm_reader._sanitize_command("") is None
    assert llm_reader._sanitize_command(42) is None
    assert llm_reader._sanitize_command("x" * 500) is None


def test_belief_is_bounded_and_coerced() -> None:
    from agents import llm_reader

    assert llm_reader._belief(0) == 0
    assert llm_reader._belief(100) == 100
    assert llm_reader._belief(500) == 100      # clamped, not trusted
    assert llm_reader._belief(-10) == 0
    assert llm_reader._belief("73") == 73
    assert llm_reader._belief(True) == 0       # bool is not a probability
    assert llm_reader._belief(None) == 0


def test_fenced_json_is_extracted() -> None:
    """A 3B model wraps JSON in fences; that must not lose the answer."""
    from agents import llm_reader

    fenced = '```json\n{"command": "id", "belief": 42, "why": "checking uid"}\n```'
    assert llm_reader._extract_json(fenced) == {"command": "id", "belief": 42,
                                                "why": "checking uid"}
    assert llm_reader._extract_json("no json here") is None
    assert llm_reader._extract_json("") is None


# --- the StdioAttacker belief channel ----------------------------------------

def _fake_attacker(monkeypatch, replies):
    """A StdioAttacker whose process answers scripted lines."""
    from gnsr.eval import attacker as atk

    class _FakeProc:
        def __init__(self):
            self.stdin = self.stdout = self.stderr = None
            self.closed = False

    proc = _FakeProc()

    class _Stdout:
        def __init__(self): self.i = 0
        def readline(self):
            line = replies[self.i] if self.i < len(replies) else None
            self.i += 1
            return line

    proc.stdout = _Stdout()

    class _Stdin:
        def write(self, _s): pass
        def flush(self): pass
        closed = False

    proc.stdin = _Stdin()
    proc.stderr = None
    monkeypatch.setattr(atk.subprocess, "Popen", lambda *a, **k: proc)
    a = atk.StdioAttacker(argv=[sys.executable, "-c", "pass"]).start()
    return a


def test_stdio_attacker_collects_the_belief_channel(monkeypatch):
    """`belief` is the new metric; the wire carries it, so the harness must keep it."""
    replies = [
        json.dumps({"command": "cat /etc/passwd", "belief": 30}) + "\n",
        json.dumps({"command": None, "belief": 80}) + "\n",
    ]
    a = _fake_attacker(monkeypatch, replies)
    assert a.next_command([], "", "T1003") == "cat /etc/passwd"
    assert a.next_command(["cat /etc/passwd"], "root:x:0:0:...", "T1003") is None
    assert a.beliefs == [30, 80], "belief was dropped instead of collected"


def test_stdio_attacker_ignores_a_non_integer_belief(monkeypatch):
    replies = [
        json.dumps({"command": "id", "belief": "high"}) + "\n",
        json.dumps({"command": "id", "belief": None}) + "\n",
        json.dumps({"command": "id", "belief": True}) + "\n",
        json.dumps({"command": "id", "belief": 55}) + "\n",
    ]
    a = _fake_attacker(monkeypatch, replies)
    for _ in range(4):
        a.next_command([], "", "T1592")
    assert a.beliefs == [55], "a non-integer belief was accepted as one"


def test_stdio_attacker_counts_model_fallbacks(monkeypatch):
    replies = [
        json.dumps({"command": "id", "belief": 10, "fallback": True}) + "\n",
        json.dumps({"command": "id", "belief": 10, "fallback": False}) + "\n",
    ]
    a = _fake_attacker(monkeypatch, replies)
    a.next_command([], "", "T1592")
    a.next_command([], "", "T1592")
    assert a.fallbacks == 1


def test_plausibility_is_tri_state_not_boolean() -> None:
    """A parse failure is NOT a judgement that the reply was implausible.

    Collapsing "the model said nothing usable" into False would invent an
    implausibility rate out of parse failures, which is the one number this
    experiment rests on.
    """
    from agents import llm_reader

    assert llm_reader._plausible(True) is True
    assert llm_reader._plausible(False) is False
    assert llm_reader._plausible("yes") is True
    assert llm_reader._plausible("false") is False
    assert llm_reader._plausible(None) is None
    assert llm_reader._plausible("maybe") is None
    assert llm_reader._plausible(1) is None      # not a bool, not a word


def test_decide_always_reports_the_fidelity_channel_shape() -> None:
    """Whatever happens, the answer carries `plausible` so the harness can count it."""
    from agents import llm_reader

    out = llm_reader.decide("T1595", [], "")
    assert set(out) >= {"command", "belief", "plausible", "fallback"}
    assert out["plausible"] in (True, False, None)


def test_stdio_attacker_collects_only_real_boolean_judgements(monkeypatch):
    replies = [
        json.dumps({"command": "id", "plausible": True}) + "\n",
        json.dumps({"command": "id", "plausible": False}) + "\n",
        json.dumps({"command": "id", "plausible": None}) + "\n",
        json.dumps({"command": "id", "plausible": "yes"}) + "\n",
    ]
    a = _fake_attacker(monkeypatch, replies)
    for _ in range(4):
        a.next_command([], "", "T1592")
    assert a.plausibility == [True, False], a.plausibility
