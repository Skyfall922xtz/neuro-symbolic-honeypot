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
# The package must be importable for the StdioAttacker tests below. The other suites in
# this repo insert `src` themselves; this one relied on the caller's PYTHONPATH, so a
# bare `pytest tests/test_llm_adversary.py` failed with ModuleNotFoundError while the
# gate scripts passed. Making it explicit here is the fix.
for _p in (ROOT / "src", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))


# A judge request must be hermetic in tests: point Ollama at a dead port so the call
# fails fast and the failure path is exercised regardless of whether the developer
# happens to have a model server running. Without this the test asserted "a failed
# judge call reports fallback=True" and PASSED only when Ollama was down — which is a
# test that inverts depending on the machine.
_DEAD_OLLAMA = "http://127.0.0.1:1"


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


def test_decide_replies_carry_no_fidelity_verdict() -> None:
    """The command-choosing reply must not smuggle a fidelity verdict onto the wire.

    The chooser model's own `plausible` measured sens 0.10 when it was allowed
    anywhere near this channel (Task 5.5); the judge role owns fidelity
    exclusively, so the field is not emitted at all — a consumer cannot
    accidentally re-merge the two channels.
    """
    from agents import llm_reader

    out = llm_reader.decide("T1595", [], "")
    assert set(out) >= {"command", "belief", "fallback"}
    assert out.get("plausible") is None


def test_stdio_attacker_ignores_a_chooser_side_fidelity_verdict(monkeypatch):
    """A payload-carried `plausible` is discarded, not collected.

    Accepting it would silently mix a blind channel into a calibrated one with
    no record of which verdict came from where. Only `kind: judge` replies add
    to `plausibility`.
    """
    replies = [
        json.dumps({"command": "id", "plausible": True}) + "\n",
        json.dumps({"command": "id", "plausible": False}) + "\n",
        json.dumps({"command": "id", "plausible": None}) + "\n",
        json.dumps({"command": "id", "plausible": "yes"}) + "\n",
    ]
    a = _fake_attacker(monkeypatch, replies)
    for _ in range(4):
        a.next_command([], "", "T1592")
    assert a.plausibility == []
    assert a.judge_asks == 0


# --- Task 5.5: the JUDGE is a separate role ----------------------------------

def test_judge_is_a_separate_message_type_on_the_wire() -> None:
    """A `judge` request gets a judgement, not a command, and exits cleanly.

    The judge and the chooser are different jobs, and merging them was the Task 5.4
    defect. This pins that the wire keeps them apart: a judge request must come back
    with `plausible` and no `command`.

    Hermetic: Ollama is pointed at a dead port so this asserts the FAILURE path on
    every machine, whether or not a model server is running.
    """
    proc = subprocess.Popen(
        [sys.executable, str(AGENT)],
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        env={"ADVERSARY_TIMEOUT_S": "1", "OLLAMA_URL": _DEAD_OLLAMA,
             "JUDGE_TIMEOUT_S": "1", "PATH": "", "SYSTEMROOT": "C:\\Windows"},
    )
    try:
        out, _ = proc.communicate(
            json.dumps({"kind": "judge", "command": "whoami",
                        "reply": "root"}).encode() + b"\n", timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        pytest.fail("judge request hung the wire")
    assert out.endswith(b"\n")
    payload = json.loads(out.decode().strip())
    assert "plausible" in payload
    assert "command" not in payload, "a judge reply must not carry a command"
    # With the model unreachable the judge reports a failed call, NOT a false
    # judgement — `fallback` is true and `plausible` is None, never False.
    assert payload["fallback"] is True
    assert payload["plausible"] is None


def test_judge_never_collapses_a_failed_call_into_implausible(monkeypatch) -> None:
    """A dead model must not manufacture an implausibility rate."""
    from agents import llm_reader

    monkeypatch.setattr(llm_reader, "_judge_ask", lambda *a, **k: None)
    out = llm_reader.judge_reply("whoami", "root")
    assert out["plausible"] is None, "a failed judge call became a judgement"
    assert out["fallback"] is True


def test_judge_parses_a_bare_answer_without_json(monkeypatch) -> None:
    """A judge that answers `false` in prose is still an answer, not a parse failure."""
    from agents import llm_reader

    monkeypatch.setattr(llm_reader, "_judge_ask", lambda *a, **k: "false — duplicated")
    assert llm_reader.judge_reply("whoami", "root\nroot")["plausible"] is False
    monkeypatch.setattr(llm_reader, "_judge_ask", lambda *a, **k: "yes, that is fine")
    assert llm_reader.judge_reply("whoami", "root")["plausible"] is None


def test_reasoning_models_keep_their_answer_in_thinking() -> None:
    """A reasoning model leaves `content` empty and puts the answer in `thinking`.

    Reading only `content` made `gpt-oss:120b-cloud` look like an all-`null` judge —
    a transport bug that reads exactly like an insensitive instrument and would have
    been reported as one. The transport must take the answer wherever it landed.
    """
    from agents import llm_reader

    assert llm_reader._ollama_reply_text(
        {"content": '{"plausible": true}', "thinking": "ignore me"}) == \
        '{"plausible": true}'
    assert llm_reader._ollama_reply_text(
        {"content": "", "thinking": '{"plausible": false}'}) == \
        '{"plausible": false}'
    assert llm_reader._ollama_reply_text({"content": "   ", "thinking": "x"}) == "x"
    assert llm_reader._ollama_reply_text({}) == ""


def test_the_judge_prompt_does_not_ask_for_a_command() -> None:
    """The whole fix: the judge prompt must have one job, not two."""
    from agents import llm_reader

    assert "command" not in llm_reader._JUDGE_SYSTEM.split("Examples:")[0].lower() \
        or "next shell command" not in llm_reader._JUDGE_SYSTEM
    assert '"plausible"' in llm_reader._JUDGE_SYSTEM
    assert "belief" not in llm_reader._JUDGE_SYSTEM, \
        "the judge must not be asked to also report suspicion"
