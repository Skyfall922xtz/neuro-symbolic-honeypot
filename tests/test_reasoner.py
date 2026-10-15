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
    CachedReasoner,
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


# --- Task 4.3: CachedReasoner ------------------------------------------------
class _Counting(Reasoner):
    """Counts how many times the underlying model is actually asked."""

    name = "counting"

    def __init__(self) -> None:
        self.calls = 0

    def is_available(self) -> bool:
        return True

    def propose(self, command, candidates, context=None):
        self.calls += 1
        return [TTPProposal(t, 0.5, source="llm") for t in candidates]


def test_cache_avoids_asking_the_same_question_twice() -> None:
    inner = _Counting()
    cache = CachedReasoner(inner)
    for _ in range(3):
        cache.propose("whoami", ["T1", "T2"])
    assert inner.calls == 1
    assert cache.stats["model_calls"] == 1
    assert cache.stats["cached_calls"] == 2


def test_cache_misses_on_a_different_candidate_list() -> None:
    inner = _Counting()
    cache = CachedReasoner(inner)
    cache.propose("whoami", ["T1", "T2"])
    cache.propose("whoami", ["T1", "T3"])
    assert inner.calls == 2


def test_cache_persists_and_reloads(tmp_path: Path) -> None:
    path = tmp_path / "c.json"
    first = _Counting()
    c1 = CachedReasoner(first, path)
    c1.propose("whoami", ["T1"])
    assert first.calls == 1

    second = _Counting()
    c2 = CachedReasoner(second, path)
    proposals = c2.propose("whoami", ["T1"])
    assert second.calls == 0                      # served from disk, model untouched
    assert [p.technique_id for p in proposals] == ["T1"]


def test_cache_round_trips_proposal_fields(tmp_path: Path) -> None:
    path = tmp_path / "c.json"
    c1 = CachedReasoner(StubReasoner(), path)
    c1.propose("whoami", ["T1"], {"memberships": {"T1": 0.75}})

    c2 = CachedReasoner(StubReasoner(), path)
    p = c2.propose("whoami", ["T1"])[0]
    assert p.technique_id == "T1"
    assert p.confidence == 0.75
    assert p.source == "stub"


def test_cache_returns_nothing_for_an_empty_candidate_list() -> None:
    inner = _Counting()
    cache = CachedReasoner(inner)
    assert cache.propose("whoami", []) == []
    assert inner.calls == 0


def test_cache_stats_are_reported() -> None:
    cache = CachedReasoner(_Counting())
    cache.propose("a", ["T1"])
    cache.propose("a", ["T1"])
    assert cache.stats == {"cached_calls": 1, "model_calls": 1, "cache_entries": 1}


class _Prefetchable(_Counting):
    """Inner reasoner exposing the thread-safe hooks that prefetch fills call."""

    name = "prefetchable"

    def _open_once(self, command, vocabulary, limit):
        self.calls += 1
        return ("{\"ranked\":[]}", [TTPProposal("T1", 0.5, source="llm-open")])

    def _rerank_once(self, command, candidates, context):
        self.calls += 1
        return ("raw", [TTPProposal(t, 0.5, source="llm") for t in candidates])


def test_prefetch_fill_counts_as_model_calls(tmp_path: Path) -> None:
    """A prefilled cache entry WAS a model request — stats must say so.

    The concurrent fill wrote straight into `_cache` without touching `misses`, so
    every prefetch-driven artifact recorded model_calls=0 even after 1899 s of real
    inference. Gate 89 reads that as "the model was never queried" and (correctly)
    refuses the run — the counter, not the gate, was wrong.
    """
    inner = _Prefetchable()
    cache = CachedReasoner(inner, tmp_path / "c.json")
    assert cache.prefetch_open(["whoami", "id", "uname"], vocabulary=None) == 3
    assert inner.calls == 3
    assert cache.stats["model_calls"] == 3
    # Replaying a prefetched key is a HIT, not a second model call.
    cache.propose_open("whoami", None)
    assert cache.stats == {"cached_calls": 1, "model_calls": 3, "cache_entries": 3}


def test_prefetch_rerank_counts_as_model_calls(tmp_path: Path) -> None:
    """Same accounting on the re-rank path."""
    inner = _Prefetchable()
    cache = CachedReasoner(inner, tmp_path / "c.json")
    n = cache.prefetch_rerank([("whoami", ["T1", "T2"], None),
                               ("id", ["T1"], None)])
    assert n == 2
    assert inner.calls == 2
    assert cache.stats == {"cached_calls": 0, "model_calls": 2, "cache_entries": 2}


# --- Task 4.3: extract_ranked — the repeated-object bug ----------------------
from gnsr.reasoning.reasoner import extract_ranked  # noqa: E402


def test_extract_ranked_single_object() -> None:
    text = '{"ranked":[{"technique_id":"T1","confidence":0.9}]}'
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T1"]


def test_extract_ranked_merges_repeated_objects() -> None:
    """The measured bug: the model emits several {"ranked":[...]} objects back to back.

    `extract_json` returned None for this and threw the whole reply away, so 23% of one
    arm's answers degraded to an alphabetical fallback even though the ranking was present.
    """
    text = ('{"ranked":[{"technique_id":"T1","confidence":0.8}]}'
            '{"ranked":[{"technique_id":"T2","confidence":0.4}]}'
            '{"ranked":[{"technique_id":"T3","confidence":0.2}]}')
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T1", "T2", "T3"]


def test_extract_ranked_preserves_model_order() -> None:
    text = ('{"ranked":[{"technique_id":"T9","confidence":0.5}]}'
            '{"ranked":[{"technique_id":"T1","confidence":0.4}]}')
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T9", "T1"]


def test_extract_ranked_tolerates_code_fences() -> None:
    text = '```json\n{"ranked":[{"technique_id":"T1","confidence":1.0}]}\n```'
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T1"]


def test_extract_ranked_tolerates_prose_around_it() -> None:
    text = 'Sure! Here is the ranking:\n{"ranked":[{"technique_id":"T1","confidence":1.0}]}\nDone.'
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T1"]


def test_extract_ranked_handles_braces_inside_a_rationale() -> None:
    text = '{"ranked":[{"technique_id":"T1","confidence":1.0,"rationale":"uses {curly} braces"}]}'
    items = extract_ranked(text)
    assert len(items) == 1 and items[0]["technique_id"] == "T1"


def test_extract_ranked_does_not_double_count_nested_objects() -> None:
    text = '{"ranked":[{"technique_id":"T1","confidence":1.0}]}'
    assert len(extract_ranked(text)) == 1


def test_extract_ranked_empty_on_garbage() -> None:
    assert extract_ranked("I cannot help with that.") == []
    assert extract_ranked("") == []


def test_llama_parse_uses_the_merged_ranking() -> None:
    r = LlamaServerReasoner(base_url=DEAD_URL)
    text = ('{"ranked":[{"technique_id":"T2","confidence":0.9}]}'
            '{"ranked":[{"technique_id":"T1","confidence":0.1}]}')
    props = r._parse(text, ["T1", "T2"], {"technique_names": {}})
    assert [p.technique_id for p in props] == ["T2", "T1"]


def test_llama_parse_still_rejects_invented_techniques() -> None:
    r = LlamaServerReasoner(base_url=DEAD_URL)
    text = '{"ranked":[{"technique_id":"T9999","confidence":1.0}]}'
    props = r._parse(text, ["T1"], {"technique_names": {}})
    assert [p.technique_id for p in props] == ["T1"]
    assert props[0].confidence == 0.0


def test_extract_ranked_merges_a_repeated_key_in_one_object() -> None:
    """The worse variant: ONE object with `ranked` repeated.

    `json.loads` parses this successfully and keeps only the LAST array, silently throwing
    away the model's top-ranked candidate. The reply looks valid, so nothing warns you.
    """
    text = ('{"ranked":[{"technique_id":"T1","confidence":0.8}],'
            '"ranked":[{"technique_id":"T2","confidence":0.4}],'
            '"ranked":[{"technique_id":"T3","confidence":0.2}]}')
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T1", "T2", "T3"]


def test_extract_json_would_have_lost_the_top_pick() -> None:
    """Documents the bug the merge fixes — kept as a regression witness."""
    import json as _json
    text = ('{"ranked":[{"technique_id":"T1","confidence":0.8}],'
            '"ranked":[{"technique_id":"T2","confidence":0.4}]}')
    assert _json.loads(text)["ranked"] == [{"technique_id": "T2", "confidence": 0.4}]
    assert [x["technique_id"] for x in extract_ranked(text)] == ["T1", "T2"]


def test_llama_parse_keeps_the_top_pick_of_a_repeated_key_reply() -> None:
    r = LlamaServerReasoner(base_url=DEAD_URL)
    text = ('{"ranked":[{"technique_id":"T2","confidence":0.9}],'
            '"ranked":[{"technique_id":"T1","confidence":0.1}]}')
    props = r._parse(text, ["T1", "T2"], {"technique_names": {}})
    assert [p.technique_id for p in props] == ["T2", "T1"]
    assert props[0].confidence == 0.9


def test_choose_sends_the_planner_prompt_verbatim_under_its_own_system_message(monkeypatch):
    """Round 6: the planner's prompt must reach the model as a QUESTION, not a command.

    `propose` wraps its argument in `build_prompt` as an attacker command and asks for
    ATT&CK technique ids, so routing the deception planner through it made the model answer
    an ATT&CK question: every action came back at confidence 0 and `SLMPlanner` silently
    returned the POLICY's decision while the rig claimed an SLM planner was driving.
    `choose` sends the caller's prompt verbatim under the deception system message.
    """
    from gnsr.reasoning import reasoner as R

    seen: dict = {}

    class _Resp:
        def raise_for_status(self) -> None:
            return None

        def json(self) -> dict:
            return {"choices": [{"message": {"content":
                '{"ranked":[{"technique_id":"stall","confidence":0.5}]}'}}]}

    def fake_post(url, json=None, timeout=None):
        seen["url"] = url
        seen["payload"] = json
        return _Resp()

    monkeypatch.setattr(R.requests, "post", fake_post)
    r = R.LlamaServerReasoner(base_url="http://example.invalid")
    props = r.choose("MY PLANNER PROMPT", ["stall", "terminate"], {"technique_names": {}})

    assert [p.technique_id for p in props if p.confidence > 0] == ["stall"]
    messages = seen["payload"]["messages"]
    assert "MY PLANNER PROMPT" in messages[1]["content"]      # verbatim, not re-wrapped
    assert "deception" in messages[0]["content"].lower()      # its OWN system prompt
    assert "granular" not in messages[0]["content"].lower()   # not the ATT&CK re-rank prompt


def test_choose_rejects_a_key_outside_the_catalogue() -> None:
    """The same hallucination gate as `propose`: an invented action key is dropped."""
    from gnsr.reasoning.reasoner import LlamaServerReasoner

    r = LlamaServerReasoner(base_url="http://example.invalid")
    props = r._parse('{"ranked":[{"technique_id":"nuke_everything","confidence":0.9}]}',
                     ["stall", "terminate"], {})
    assert all(p.confidence == 0.0 for p in props)


def test_stub_reasoner_cannot_choose() -> None:
    """A reasoner that cannot choose degrades to "no proposals", never to a crash."""
    from gnsr.reasoning.reasoner import StubReasoner

    assert StubReasoner().choose("prompt", ["stall"]) == []


def test_cached_reasoner_memoises_choices_separately_from_reranks() -> None:
    """`choose` and `propose` send different system prompts, so they must not share keys."""
    from gnsr.reasoning.reasoner import CachedReasoner

    inner = _Counting()
    cache = CachedReasoner(inner)
    cache.choose("PROMPT", ["stall"])
    cache.choose("PROMPT", ["stall"])
    assert cache.stats == {"cached_calls": 1, "model_calls": 1, "cache_entries": 1}
    # A re-rank with the same text is a DIFFERENT question and must not hit that entry.
    cache.propose("PROMPT", ["stall"])
    assert cache.stats["cache_entries"] == 2
