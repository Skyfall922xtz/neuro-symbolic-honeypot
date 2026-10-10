"""Tests for the Task 4.13 deception metrics.

Every metric is checked against a constructed case whose answer is derivable by hand, so the
numbers in the report are traceable to a definition rather than to the implementation.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.deception import (  # noqa: E402
    HIGH_IMPACT_ACTIONS,
    SessionRecord,
    TurnRecord,
    cost_asymmetry,
    deception_persistence,
    dwell_turns,
    dwell_wall_clock_ms,
    from_closed_loop,
    intelligence_yield,
    interaction_depth,
    normalized_ttp_entropy,
    summarize,
    ttp_entropy,
)


def _session(sid: str, commands: list[str], actions: list[str], *,
             named: list[str] | None = None, completed: bool = True,
             abandoned: bool = False, latencies: list[float] | None = None) -> SessionRecord:
    latencies = latencies or [None] * len(commands)
    return SessionRecord(
        session_id=sid,
        technique_id=None,
        turns=[TurnRecord(i, c, a, latency_ms=latencies[i])
               for i, (c, a) in enumerate(zip(commands, actions))],
        completed=completed,
        abandoned=abandoned,
        techniques_named=named or [],
    )


# --- entropy -----------------------------------------------------------------
def test_entropy_is_zero_for_one_outcome() -> None:
    s = _session("a", ["whoami"], ["expose_system_inventory"], named=["T1033"])
    assert ttp_entropy([s]) == 0.0
    assert normalized_ttp_entropy([s]) == 0.0


def test_entropy_of_four_equal_outcomes_is_two_bits() -> None:
    sessions = [_session(f"s{i}", ["c"], ["stall"], named=[f"T{i}"]) for i in range(4)]
    assert abs(ttp_entropy(sessions) - 2.0) < 1e-12
    assert abs(normalized_ttp_entropy(sessions) - 1.0) < 1e-12


def test_entropy_of_a_skewed_distribution() -> None:
    # 3 of one label, 1 of another -> H = 0.811 bits
    sessions = [_session("a", ["c"], ["stall"], named=["T1"]) for _ in range(3)]
    sessions.append(_session("b", ["c"], ["stall"], named=["T2"]))
    assert abs(ttp_entropy(sessions) - 0.8112781244591328) < 1e-9


def test_entropy_ignores_empty_named_lists() -> None:
    assert ttp_entropy([_session("a", ["c"], ["stall"])]) == 0.0


# --- yield, depth ------------------------------------------------------------
def test_intelligence_yield_counts_distinct_ttps_per_session() -> None:
    s = _session("a", ["c", "d"], ["stall", "stall"], named=["T1", "T1", "T2"])
    assert intelligence_yield([s]) == 2.0


def test_interaction_depth_counts_distinct_commands() -> None:
    s = _session("a", ["ls", "ls", "whoami"], ["stall"] * 3)
    assert interaction_depth([s]) == 2.0


def test_metrics_on_no_sessions_are_zero() -> None:
    assert intelligence_yield([]) == 0.0
    assert interaction_depth([]) == 0.0
    assert deception_persistence([]) == 0.0


# --- persistence -------------------------------------------------------------
def test_persistence_counts_sessions_that_escalate() -> None:
    escalated = _session("a", ["cat /etc/shadow"], ["expose_credential_store"])
    stayed = _session("b", ["whoami"], ["expose_system_inventory"])
    assert deception_persistence([escalated, stayed]) == 0.5


def test_persistence_is_one_when_every_session_escalates() -> None:
    s = _session("a", ["c"], ["present_persistence_hook"])
    assert deception_persistence([s]) == 1.0


def test_low_impact_actions_do_not_count_as_escalation() -> None:
    s = _session("a", ["ls", "cat x"], ["expose_system_inventory", "expose_file_share"])
    assert s.escalated is False
    assert deception_persistence([s]) == 0.0


def test_high_impact_set_is_the_three_payoff_surfaces() -> None:
    assert HIGH_IMPACT_ACTIONS == {
        "expose_credential_store", "present_persistence_hook", "offer_network_path",
    }


# --- dwell -------------------------------------------------------------------
def test_dwell_turns_mean_and_median() -> None:
    sessions = [_session("a", ["x"] * 2, ["stall"] * 2), _session("b", ["y"] * 6, ["stall"] * 6)]
    out = dwell_turns(sessions)
    assert out["mean"] == 4.0 and out["median"] == 4.0 and out["n"] == 2


def test_wall_clock_dwell_is_absent_without_timings() -> None:
    assert dwell_wall_clock_ms([_session("a", ["x"], ["stall"])]) == {"mean_ms": None, "n": 0}


def test_wall_clock_dwell_sums_per_turn_latency() -> None:
    s = _session("a", ["x", "y"], ["stall", "stall"], latencies=[1.5, 2.5])
    assert s.wall_clock_ms == 4.0
    assert dwell_wall_clock_ms([s])["mean_ms"] == 4.0


# --- cost --------------------------------------------------------------------
def test_cost_asymmetry_without_an_attacker_model_invents_nothing() -> None:
    s = _session("a", ["x", "y"], ["stall", "stall"], latencies=[2.0, 4.0])
    out = cost_asymmetry([s])
    assert out["defender_total_ms"] == 6.0
    assert out["defender_per_command_ms"] == 3.0
    assert out["attacker_cost_model"] == "absent"
    assert out["advantage_ratio"] is None


def test_cost_asymmetry_computes_a_ratio_when_given_a_model() -> None:
    s = _session("a", ["x", "y"], ["stall", "stall"], latencies=[2.0, 4.0])
    out = cost_asymmetry([s], attacker_cost_per_command=30.0)
    assert out["attacker_total"] == 60.0
    assert out["advantage_ratio"] == 10.0


# --- adapters ----------------------------------------------------------------
def test_from_closed_loop_accepts_dicts_and_objects() -> None:
    class R:
        session_id = "obj"
        technique_id = "T1"
        completed = True
        abandoned = False
        techniques_named = ["T1"]
        turns = [TurnRecord(0, "whoami", "expose_system_inventory")]

    rows = [{"session_id": "d", "technique_id": "T2", "completed": False,
             "abandoned": True, "techniques_named": ["T2"],
             "turns": [{"index": 0, "command": "ls", "action": "stall"}]},
            R()]
    out = from_closed_loop(rows)
    assert [s.session_id for s in out] == ["d", "obj"]
    assert out[0].abandoned is True and out[1].completed is True
    assert out[0].turns[0].command == "ls" and out[1].turns[0].command == "whoami"


def test_from_closed_loop_tolerates_missing_turns() -> None:
    out = from_closed_loop([{"session_id": "x", "techniques_named": ["T1"]}])
    assert out[0].turns == []
    assert out[0].depth == 0


def test_summarize_reports_every_metric() -> None:
    s = _session("a", ["cat /etc/shadow"], ["expose_credential_store"], named=["T1003.008"])
    out = summarize([s], name="toy")
    for key in ("ttp_entropy_bits", "ttp_entropy_normalized", "distinct_ttps_named",
                "intelligence_yield_ttps_per_session", "interaction_depth_commands_per_session",
                "deception_persistence", "dwell_turns", "dwell_wall_clock", "cost_asymmetry",
                "completion_rate", "abandon_rate"):
        assert key in out, key
    assert out["deception_persistence"] == 1.0
    assert out["completion_rate"] == 1.0
    assert out["abandon_rate"] == 0.0
