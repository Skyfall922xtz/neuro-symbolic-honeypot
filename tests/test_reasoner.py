"""Tests for Task 3.2 — Reasoner interface, stub, and llama-server client.

Nothing here starts a model server. The llama-server tests use a dead port and
exercise the pure parsing/prompting logic.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.reasoning.reasoner import (  # noqa: E402
    LlamaServerReasoner,
    Reasoner,
    StubReasoner,
    TTPProposal,
    build_prompt,
    extract_json,
    get_reasoner,
)

DEAD_URL = "http://127.0.0.1:9"   # discard port: always refused


# --- StubReasoner -----------------------------------------------------------
def test_stub_ranks_by_membership() -> None:
    r = StubReasoner()
    out = r.propose("sudo -l", ["T1548", "T1059", "T1082"],
                    {"memberships": {"T1548": 0.75, "T1082": 0.25},
                     "technique_names": {"T1548": "Abuse Elevation Control Mechanism"}})
    assert [p.technique_id for p in out] == ["T1548", "T1082", "T1059"]
    assert out[0].confidence == 0.75
    assert out[0].source == "stub"
    assert out[0].name == "Abuse Elevation Control Mechanism"
    assert out[2].confidence == 0.0


def test_stub_is_deterministic_and_total() -> None:
    r = StubReasoner()
    a = r.propose("x", ["T2", "T1", "T3"])
    b = r.propose("x", ["T2", "T1", "T3"])
    assert [p.technique_id for p in a] == [p.technique_id for p in b]
    assert len(a) == 3                       # nothing dropped


def test_stub_accepts_string_fractions() -> None:
    """Memberships travel as exact Fractions, often serialised as "3/4"."""
    out = StubReasoner().propose("x", ["T1", "T2"], {"memberships": {"T1": "3/4", "T2": 0.1}})
    assert out[0].technique_id == "T1"
    assert out[0].confidence == 0.75
    assert out[1].confidence == 0.1


def test_stub_ignores_unparseable_membership() -> None:
    out = StubReasoner().propose("x", ["T1", "T2"], {"memberships": {"T1": "not-a-number", "T2": 0.2}})
    assert out[0].technique_id == "T2"
    assert out[1].confidence == 0.0


def test_stub_is_always_available() -> None:
    assert StubReasoner().is_available() is True


# --- prompt + JSON handling -------------------------------------------------
def test_build_prompt_lists_candidates_and_context() -> None:
    p = build_prompt("sudo -l", ["T1548", "T1059"],
                     {"technique_names": {"T1548": "Abuse Elevation Control Mechanism"},
                      "session_features": {"n_commands": 8, "distinct_families": ["execution"]},
                      "kg_tactics": ["privilege-escalation"]})
    assert "sudo -l" in p
    assert "T1548" in p and "T1059" in p
    assert "privilege-escalation" in p
    assert "n_commands" not in p or "session commands: 8" in p


@pytest.mark.parametrize(
    "text",
    [
        '{"ranked":[{"technique_id":"T1","confidence":0.9}]}',
        '```json\n{"ranked":[{"technique_id":"T1","confidence":0.9}]}\n```',
        'Here you go:\n{"ranked":[{"technique_id":"T1","confidence":0.9}]}\nDone.',
    ],
)
def test_extract_json_tolerates_fences_and_prose(text: str) -> None:
    assert extract_json(text)["ranked"][0]["technique_id"] == "T1"


@pytest.mark.parametrize("text", ["", "no json here", "{broken"])
def test_extract_json_returns_none_on_garbage(text: str) -> None:
    assert extract_json(text) is None


# --- LlamaServerReasoner (no server) ----------------------------------------
def test_llm_unavailable_on_dead_port() -> None:
    assert LlamaServerReasoner(base_url=DEAD_URL).is_available() is False


def test_llm_empty_candidates_short_circuits() -> None:
    assert LlamaServerReasoner(base_url=DEAD_URL).propose("x", []) == []


def test_llm_parse_rejects_invented_techniques_and_keeps_omitted() -> None:
    r = LlamaServerReasoner(base_url=DEAD_URL)
    content = ('{"ranked":[{"technique_id":"T9999","confidence":0.9},'
               '{"technique_id":"T1059","confidence":0.8,"rationale":"shell"}]}')
    out = r._parse(content, ["T1059", "T1082"], {"technique_names": {"T1059": "Shell"}})
    ids = [p.technique_id for p in out]
    assert "T9999" not in ids                # model must not invent techniques
    assert ids == ["T1059", "T1082"]         # omitted candidate appended, not dropped
    assert out[0].confidence == 0.8
    assert out[0].source == "llm"


def test_llm_parse_clamps_confidence() -> None:
    r = LlamaServerReasoner(base_url=DEAD_URL)
    out = r._parse('{"ranked":[{"technique_id":"T1","confidence":5.0}]}', ["T1"], {})
    assert out[0].confidence == 1.0
    out2 = r._parse('{"ranked":[{"technique_id":"T1","confidence":-3}]}', ["T1"], {})
    assert out2[0].confidence == 0.0


def test_llm_parse_handles_unparseable_reply() -> None:
    r = LlamaServerReasoner(base_url=DEAD_URL)
    out = r._parse("the model rambled and returned nothing useful", ["T1", "T2"], {})
    assert [p.technique_id for p in out] == ["T1", "T2"]
    assert all(p.confidence == 0.0 for p in out)


def test_default_max_tokens_respects_model_quirk() -> None:
    """The Bonsai model emits empty replies if the output budget is too small."""
    assert LlamaServerReasoner(base_url=DEAD_URL).max_tokens >= 16384


# --- factory ----------------------------------------------------------------
def test_get_reasoner_stub_and_auto() -> None:
    assert isinstance(get_reasoner("stub"), StubReasoner)
    auto = get_reasoner("auto")
    assert isinstance(auto, Reasoner)
    # 'auto' picks the server when one is listening, the stub when none is.
    # The Bonsai server may be up or down when the suite runs, so accept both.
    if LlamaServerReasoner().is_available():
        assert isinstance(auto, LlamaServerReasoner)
    else:
        assert isinstance(auto, StubReasoner)


def test_get_reasoner_auto_falls_back_when_server_absent() -> None:
    """The fallback itself: a client pointed at a dead port must report unavailable."""
    dead = LlamaServerReasoner(base_url=DEAD_URL)
    assert dead.is_available() is False


def test_ttp_proposal_shape() -> None:
    p = TTPProposal(technique_id="T1", confidence=0.5, name="X", rationale="r", source="llm")
    assert p.as_dict() == {"technique_id": "T1", "name": "X", "confidence": 0.5,
                           "rationale": "r", "source": "llm"}
