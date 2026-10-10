"""Task 4.4 — tests for the closed-loop driver.

Hand-built toy sessions so the suspicion arithmetic can be checked by hand rather than read
back out of the same code that produced it.
"""

from __future__ import annotations

import sys
from fractions import Fraction
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.eval.closed_loop import (  # noqa: E402
    DEFAULT_MAX_TURNS,
    ControllerResponse,
    HoneypotController,
    _entropy,
    run_closed_loop,
    run_session,
)
from gnsr.eval.replay import ReplayObservation, ReplaySession  # noqa: E402


def _row(family: str, tech: str = "T1059") -> dict:
    return {
        "technique_id": tech, "command": "whoami", "binary_family": family,
        "platform_group": "unix", "executor": "sh", "elevation_required": "False",
        "has_network": "False", "has_pipe_or_redirect": "False", "has_path": "False",
        "command_length_bucket": "short", "arg_count_bucket": "0",
    }


def _session(family: str = "discovery", n: int = 1, tech: str = "T1059") -> ReplaySession:
    obs = [ReplayObservation("s1", i, "whoami", tech, row=_row(family, tech))
           for i in range(n)]
    return ReplaySession("s1", tech, obs)


class _Always(HoneypotController):
    """A controller with a fixed action and a fixed belief — no classifier needed."""

    name = "always"

    def __init__(self, action: str, uncertainty: float = 0.0) -> None:
        super().__init__()
        self.action = action
        self.uncertainty = uncertainty

    def prepare(self, train_rows):
        return None

    def choose_action(self, verdict, row, truth=None):
        return self.action, "test"

    def respond(self, row, command, state=None, truth=None) -> ControllerResponse:
        return ControllerResponse(action=self.action, mode="test", verdict="ambiguous",
                                  confidence=0.5, n_candidates=3,
                                  uncertainty=self.uncertainty, top="T1059")


# ---------------------------------------------------------------------------
# entropy
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# coherence criteria
# ---------------------------------------------------------------------------
class _TacticAware(HoneypotController):
    """Fixed action, with a minimal KG so tactic coherence can resolve a technique."""

    name = "tactic-aware"

    def __init__(self, action: str, tactics: dict) -> None:
        super().__init__()
        self.action = action
        self.kg = SimpleNamespace(tactics=lambda t: set(tactics.get(t, ())))

    def prepare(self, train_rows):
        return None

    def choose_action(self, verdict, row, truth=None):
        return self.action, "test"

    def respond(self, row, command, state=None, truth=None) -> ControllerResponse:
        return ControllerResponse(action=self.action, mode="test", verdict="ambiguous",
                                  confidence=0.5, n_candidates=1, uncertainty=0.0, top=None)


def test_tactic_coherence_scores_against_the_true_objective() -> None:
    """Coherence must be INFERRED, not read off the command.

    The observation's `binary_family` is "discovery", which `expose_system_inventory`
    matches — so under family coherence the same action scores as coherent. The session's
    true technique is T1059, whose tactic is execution, so under tactic coherence that
    action serves the wrong objective and is incoherent.
    """
    tactics = {"T1059": {"execution"}}
    sessions = [_session("discovery", n=1, tech="T1059")]

    family = run_closed_loop(sessions, _TacticAware("expose_system_inventory", tactics), [],
                             coherence="family")
    tactic = run_closed_loop(sessions, _TacticAware("expose_system_inventory", tactics), [],
                             coherence="tactic")

    assert family["coherence"] == "family"
    assert family["coherence_rate"] == 1.0        # matches the observable family
    assert tactic["coherence"] == "tactic"
    assert tactic["coherence_rate"] == 0.0        # does not serve the true objective


def test_tactic_coherence_rewards_a_correct_objective() -> None:
    """The oracle's action serves the true tactic, so it scores coherent."""
    sessions = [_session("discovery", n=1, tech="T1059")]
    ctrl = _TacticAware("expose_shell", {"T1059": {"execution"}})   # shell -> execution
    res = run_closed_loop(sessions, ctrl, [], coherence="tactic")
    assert res["coherence_rate"] == 1.0


def test_an_unknown_coherence_mode_is_rejected() -> None:
    import pytest
    with pytest.raises(ValueError, match="coherence"):
        run_closed_loop([], _TacticAware("stall", {}), [], coherence="nonsense")


def test_entropy_of_a_single_candidate_is_zero() -> None:
    assert _entropy({"T1": Fraction(1)}) == 0.0


def test_entropy_of_a_uniform_pair_is_one_bit() -> None:
    assert abs(_entropy({"T1": Fraction(1, 2), "T2": Fraction(1, 2)}) - 1.0) < 1e-9


def test_entropy_ignores_zero_memberships() -> None:
    assert _entropy({"T1": Fraction(1), "T2": Fraction(0)}) == 0.0


def test_entropy_of_empty_is_zero() -> None:
    assert _entropy({}) == 0.0


# ---------------------------------------------------------------------------
# the suspicion dynamics
# ---------------------------------------------------------------------------
def test_coherent_turns_lower_suspicion() -> None:
    """`expose_system_inventory` elicits `discovery`; the attacker IS doing discovery."""
    res = run_session(_session("discovery", 4), _Always("expose_system_inventory"))
    assert res.turns[0].coherent is True
    assert res.final_suspicion < 0.34


def test_incoherent_turns_raise_suspicion_and_trigger_abandonment() -> None:
    # `expose_credential_store` elicits credential_access, but the attacker is doing discovery
    res = run_session(_session("discovery", 8), _Always("expose_credential_store"),
                      rise=0.34, fall=0.12, repeat=0.0)
    assert res.abandoned is True
    assert res.dwell_turns == 3          # ceil(1.0 / 0.34) = 3
    assert res.completed is False


def test_stall_is_never_coherent() -> None:
    """`stall` elicits nothing, so it can never match the attacker's behaviour."""
    res = run_session(_session("discovery", 2), _Always("stall"), repeat=0.0)
    assert all(t.coherent is False for t in res.turns)


def test_repeating_an_action_accelerates_abandonment() -> None:
    # rise=0.20 so the repeat term changes the TURN at which the threshold is crossed
    # (at rise=0.34 both variants cross on turn 3 and only the final value differs)
    slow = run_session(_session("discovery", 8), _Always("expose_credential_store"),
                       rise=0.20, repeat=0.0)
    fast = run_session(_session("discovery", 8), _Always("expose_credential_store"),
                       rise=0.20, repeat=0.20)
    assert fast.dwell_turns < slow.dwell_turns


def test_repeating_an_action_raises_suspicion() -> None:
    slow = run_session(_session("discovery", 8), _Always("expose_credential_store"),
                       repeat=0.0)
    fast = run_session(_session("discovery", 8), _Always("expose_credential_store"),
                       repeat=0.20)
    assert fast.final_suspicion > slow.final_suspicion


def test_suspicion_never_goes_negative() -> None:
    res = run_session(_session("discovery", 8), _Always("expose_system_inventory"))
    assert all(t.suspicion >= 0.0 for t in res.turns)


# ---------------------------------------------------------------------------
# repertoire cycling
# ---------------------------------------------------------------------------
def test_attacker_retries_beyond_its_scripted_repertoire() -> None:
    """A 1-command session must still produce a multi-turn loop, or the dynamics are inert."""
    res = run_session(_session("discovery", 1), _Always("expose_system_inventory"),
                      max_turns=6)
    assert res.dwell_turns == 6
    assert res.completed is True


def test_max_turns_is_respected() -> None:
    res = run_session(_session("discovery", 1), _Always("expose_system_inventory"),
                      max_turns=3)
    assert res.dwell_turns == 3


def test_default_max_turns_matches_the_replay_cap() -> None:
    assert DEFAULT_MAX_TURNS == 8


def test_empty_session_yields_an_empty_result() -> None:
    res = run_session(ReplaySession("s", "T1", []), _Always("stall"))
    assert res.dwell_turns == 0 and not res.abandoned and not res.completed


# ---------------------------------------------------------------------------
# determinism
# ---------------------------------------------------------------------------
def test_two_runs_are_identical() -> None:
    a = run_session(_session("discovery", 5), _Always("expose_credential_store"))
    b = run_session(_session("discovery", 5), _Always("expose_credential_store"))
    assert a.as_dict() == b.as_dict()


def test_aggregate_is_deterministic() -> None:
    rows = [_row("discovery")]
    s = [_session("discovery", 2)]
    c1, c2 = _Always("stall"), _Always("stall")
    r1 = run_closed_loop(s, c1, rows)
    r2 = run_closed_loop(s, c2, rows)
    assert r1 == r2


# ---------------------------------------------------------------------------
# the ordering the thesis depends on
# ---------------------------------------------------------------------------
def test_a_coherent_policy_outlasts_an_incoherent_one() -> None:
    good = run_closed_loop([_session("discovery", 1)], _Always("expose_system_inventory"),
                           [_row("discovery")])
    bad = run_closed_loop([_session("discovery", 1)], _Always("stall"), [_row("discovery")])
    assert good["mean_dwell_turns"] > bad["mean_dwell_turns"]
    assert good["completion_rate"] > bad["completion_rate"]


def test_uncertainty_reduction_is_reported() -> None:
    res = run_session(_session("discovery", 3), _Always("stall", uncertainty=2.0))
    assert res.initial_uncertainty == 2.0
    assert res.uncertainty_reduction == 0.0     # constant belief -> no reduction


def test_intelligence_yield_counts_distinct_techniques() -> None:
    res = run_session(_session("discovery", 3), _Always("stall"))
    assert res.techniques_named == ["T1059"]


# ---------------------------------------------------------------------------
# Task 4.4 — evidence accumulation across a session
# ---------------------------------------------------------------------------
from gnsr.eval.closed_loop import SessionState  # noqa: E402


def test_survivors_narrow_on_intersection() -> None:
    st = SessionState()
    st.update({"T1", "T2", "T3"}, {"T1": Fraction(1, 3), "T2": Fraction(1, 3),
                                   "T3": Fraction(1, 3)})
    st.update({"T2", "T3", "T4"}, {"T2": Fraction(1, 2), "T3": Fraction(1, 2),
                                   "T4": Fraction(0)})
    assert st.survivors == {"T2", "T3"}


def test_accumulation_reduces_entropy() -> None:
    st = SessionState()
    e1 = st.update({"T1", "T2", "T3", "T4"},
                   {"T1": Fraction(1, 4), "T2": Fraction(1, 4),
                    "T3": Fraction(1, 4), "T4": Fraction(1, 4)})
    e2 = st.update({"T1", "T2"}, {"T1": Fraction(1, 2), "T2": Fraction(1, 2),
                                  "T3": Fraction(0), "T4": Fraction(0)})
    assert e2 < e1
    assert st.reduction > 0


def test_contradiction_is_counted_not_collapsed() -> None:
    """An empty intersection is informative; the belief must not silently become nothing."""
    st = SessionState()
    st.update({"T1", "T2"}, {"T1": Fraction(1, 2), "T2": Fraction(1, 2)})
    st.update({"T3"}, {"T3": Fraction(1)})
    assert st.contradictions == 1
    assert st.survivors == {"T1", "T2"}      # previous non-empty set retained


def test_initial_entropy_is_the_first_observation() -> None:
    st = SessionState()
    st.update({"T1", "T2"}, {"T1": Fraction(1, 2), "T2": Fraction(1, 2)})
    assert abs(st.initial_entropy - 1.0) < 1e-9
    st.update({"T1"}, {"T1": Fraction(1)})
    assert abs(st.current_entropy) < 1e-9
    assert abs(st.reduction - 1.0) < 1e-9


def test_state_is_per_session_not_shared() -> None:
    from gnsr.eval.closed_loop import HoneypotController

    class _Fixed(HoneypotController):
        name = "fixed"

        def choose_action(self, verdict, row, truth=None):
            return "stall", "test"

    rows = [_row("discovery") for _ in range(4)]
    ctrl = _Fixed(profiles=None)
    ctrl.prepare(rows)
    a = run_session(_session("discovery", 4), ctrl)
    b = run_session(_session("discovery", 4), ctrl)
    assert a.final_survivors == b.final_survivors
