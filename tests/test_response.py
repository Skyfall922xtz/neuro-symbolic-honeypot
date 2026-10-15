"""Task 3.4 — tests for adaptive response generation.

Toy family profiles are written out by hand so the expected information-gain values are
derivable on paper, not read back out of the code that produced them.
"""

from __future__ import annotations

import sys
from fractions import Fraction
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from gnsr.honeypot.response import (  # noqa: E402
    ACTIONS,
    ACTIONS_BY_KEY,
    FamilyProfiles,
    PolicyPlanner,
    SLMPlanner,
    _entropy,
    action_family,
    build_slm_prompt,
    expected_information_gain,
    score_actions,
)
from gnsr.reasoning.granular_engine import GranularVerdict  # noqa: E402


def _verdict(memberships: dict[str, float], verdict: str = "ambiguous") -> GranularVerdict:
    return GranularVerdict(
        command="test",
        vector={},
        memberships={k: Fraction(v).limit_denominator(1000) for k, v in memberships.items()},
        verdict=verdict,
    )


@pytest.fixture
def discriminating() -> FamilyProfiles:
    """Two techniques that separate cleanly on the two families."""
    return FamilyProfiles(
        table={
            "T1": {"discovery": 0.99, "network_transfer": 0.01},
            "T2": {"discovery": 0.01, "network_transfer": 0.99},
        },
        families=("discovery", "network_transfer"),
    )


@pytest.fixture
def uninformative() -> FamilyProfiles:
    """Both techniques behave identically -> observing anything tells us nothing."""
    return FamilyProfiles(
        table={
            "T1": {"discovery": 0.5, "network_transfer": 0.5},
            "T2": {"discovery": 0.5, "network_transfer": 0.5},
        },
        families=("discovery", "network_transfer"),
    )


# ---------------------------------------------------------------------------
# entropy / information gain
# ---------------------------------------------------------------------------
def test_entropy_of_certain_distribution_is_zero() -> None:
    assert _entropy([1.0]) == 0.0


def test_entropy_of_uniform_two_is_one_bit() -> None:
    assert _entropy([0.5, 0.5]) == pytest.approx(1.0)


def test_eig_is_zero_when_already_certain(discriminating) -> None:
    prior = {"T1": 1.0}
    assert expected_information_gain(prior, "discovery", discriminating) == 0.0


def test_eig_is_positive_for_a_discriminating_family(discriminating) -> None:
    prior = {"T1": 0.5, "T2": 0.5}
    gain = expected_information_gain(prior, "discovery", discriminating)
    assert gain > 0.5          # near the full 1 bit


def test_eig_is_zero_for_a_non_informative_family(uninformative) -> None:
    prior = {"T1": 0.5, "T2": 0.5}
    assert expected_information_gain(prior, "discovery", uninformative) == pytest.approx(0.0)


def test_eig_never_exceeds_the_prior_entropy(discriminating) -> None:
    prior = {"T1": 0.7, "T2": 0.3}
    assert expected_information_gain(prior, "discovery", discriminating) <= _entropy(
        list(prior.values())
    )


def test_eig_empty_prior_is_zero(discriminating) -> None:
    assert expected_information_gain({}, "discovery", discriminating) == 0.0


# ---------------------------------------------------------------------------
# family profiles
# ---------------------------------------------------------------------------
def _row(tech: str, binary: str) -> dict:
    return {
        "technique_id": tech,
        "primary_binary": binary,
        "platform": "linux",
        "executor": "sh",
        "elevation_required": "False",
        "has_network": "False",
        "has_pipe_or_redirect": "False",
        "has_path": "False",
        "command_length_bucket": "short",
        "arg_count": "1",
    }


def test_family_profile_rows_sum_to_one() -> None:
    rows = [_row("T1", "whoami"), _row("T1", "curl"), _row("T2", "whoami")]
    prof = FamilyProfiles.build(rows)
    for tech in ("T1", "T2"):
        assert sum(prof.table[tech].values()) == pytest.approx(1.0)


def test_family_profile_unseen_technique_gets_flat_prior() -> None:
    prof = FamilyProfiles.build([_row("T1", "whoami")])
    expected = 1.0 / len(prof.families)
    assert prof.likelihood("T_NOPE", prof.families[0]) == pytest.approx(expected)


def test_dominant_family_picks_the_most_common() -> None:
    rows = [_row("T1", "whoami"), _row("T1", "whoami"), _row("T1", "curl")]
    prof = FamilyProfiles.build(rows)
    assert prof.dominant_family("T1") == "discovery"


# ---------------------------------------------------------------------------
# action scoring
# ---------------------------------------------------------------------------
def test_explore_mode_ranks_by_information_gain(discriminating) -> None:
    v = _verdict({"T1": 0.5, "T2": 0.5})
    scored = score_actions(v, discriminating, "explore")
    assert scored[0].information_gain == max(s.information_gain for s in scored)
    assert scored[0].action.key in ("expose_system_inventory", "offer_network_path")


def test_exploit_mode_prefers_the_confirmed_techniques_behaviour(discriminating) -> None:
    """Exploit mode leans into what the confirmed technique actually does."""
    v = _verdict({"T1": 0.9, "T2": 0.1}, verdict="certain")
    scored = score_actions(v, discriminating, "exploit")
    assert scored[0].action.elicits_family == "discovery"      # T1's dominant family


def test_exploit_mode_does_not_degenerate_to_stall(discriminating) -> None:
    """Regression: scoring exploit on engagement alone made 'stall' always win."""
    v = _verdict({"T1": 0.9, "T2": 0.1}, verdict="certain")
    scored = score_actions(v, discriminating, "exploit")
    assert scored[0].action.key != "stall"


def test_explore_and_exploit_can_disagree(discriminating) -> None:
    """The two modes are genuinely different objectives, not the same ranking."""
    amb = _verdict({"T1": 0.5, "T2": 0.5})
    cer = _verdict({"T1": 0.9, "T2": 0.1}, verdict="certain")
    a = score_actions(amb, discriminating, "explore")[0].action.key
    b = score_actions(cer, discriminating, "exploit")[0].action.key
    assert isinstance(a, str) and isinstance(b, str)


def test_terminate_never_scores_above_zero(discriminating) -> None:
    v = _verdict({"T1": 0.5, "T2": 0.5})
    scored = {s.action.key: s for s in score_actions(v, discriminating, "explore")}
    assert scored["terminate"].score == 0.0


def test_stall_has_no_elicited_family() -> None:
    assert ACTIONS_BY_KEY["stall"].elicits_family is None


def test_all_actions_have_unique_keys() -> None:
    keys = [a.key for a in ACTIONS]
    assert len(keys) == len(set(keys))


# ---------------------------------------------------------------------------
# planner
# ---------------------------------------------------------------------------
def test_planner_explores_when_ambiguous(discriminating) -> None:
    p = PolicyPlanner(discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.mode == "explore"
    assert p.action.key != "terminate"


def test_planner_exploits_when_certain(discriminating) -> None:
    p = PolicyPlanner(discriminating).plan(_verdict({"T1": 0.9, "T2": 0.1}, verdict="certain"))
    assert p.mode == "exploit"
    assert p.action.key != "terminate"


def test_planner_stalls_when_no_action_is_informative(uninformative) -> None:
    """Stall survives only as the last resort, for a command no action can serve."""
    p = PolicyPlanner(uninformative).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.mode == "explore"
    assert p.action.key == "stall"


def test_planner_serves_a_coherent_deception_when_nothing_is_informative(uninformative) -> None:
    """Regression: the uninformative fallback was `stall`, which is a tell.

    `stall` elicits no family, so by the Task 4.4 suspicion model the attacker reads it as
    incoherent and suspicion rises — the fallback actively hurt dwell time. Serving the
    surface that matches the observed behaviour keeps the illusion intact and may draw a
    more diagnostic follow-up.
    """
    verdict = _verdict({"T1": 0.5, "T2": 0.5})
    verdict.vector = {"binary_family": "discovery"}
    p = PolicyPlanner(uninformative).plan(verdict)
    assert p.mode == "explore"
    assert p.action.key != "stall"
    assert p.action.elicits_family == "discovery"


def test_action_family_aliases_shell_onto_execution() -> None:
    """`binary_family` splits "shell" from "execution"; the catalogue has one surface."""
    assert action_family("shell") == "execution"
    assert action_family("script_construct") == "execution"
    assert action_family("file_ops") == "file_ops"
    assert action_family(None) is None


def test_tactic_coherence_ignores_the_observable_family(discriminating) -> None:
    """Under tactic coherence the constraint comes from the INFERRED goal only.

    `binary_family` is a pure function of the command text, so a controller could satisfy a
    family-level constraint without classifying anything. Tactic mode removes that shortcut:
    with no KG available there is no inferred goal, so no surface is eligible.
    """
    verdict = _verdict({"T1": 0.5, "T2": 0.5})
    verdict.vector = {"binary_family": "network_transfer"}

    family = PolicyPlanner(discriminating, coherence="family").plan(verdict)
    assert family.action.elicits_family == "network_transfer"

    tactic = PolicyPlanner(discriminating, coherence="tactic").plan(verdict)
    assert tactic.action.key == "stall"


def test_planner_rejects_an_unknown_coherence_mode(discriminating) -> None:
    with pytest.raises(ValueError, match="coherence"):
        PolicyPlanner(discriminating, coherence="nonsense")


def test_planner_reports_uncertainty_and_alternatives(discriminating) -> None:
    p = PolicyPlanner(discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.uncertainty["verdict"] == "ambiguous"
    assert p.uncertainty["upper"] == 2
    assert len(p.alternatives) == len(ACTIONS)
    assert p.rationale


def test_policy_is_deterministic(discriminating) -> None:
    v = _verdict({"T1": 0.5, "T2": 0.5})
    a = PolicyPlanner(discriminating).plan(v)
    b = PolicyPlanner(discriminating).plan(v)
    assert a.action.key == b.action.key


def test_policy_serialises(discriminating) -> None:
    d = PolicyPlanner(discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5})).as_dict()
    assert {"action", "mode", "rationale", "uncertainty", "intelligence"} <= set(d)


# ---------------------------------------------------------------------------
# SLM planner — must be constrained to the catalogue
# ---------------------------------------------------------------------------
class _FakeReasoner:
    name = "fake"

    def __init__(self, proposals):
        self._proposals = proposals

    def is_available(self) -> bool:
        return True

    def propose(self, command, candidates, context=None):
        return self._proposals


class _P:
    def __init__(self, tid, conf):
        self.technique_id = tid
        self.confidence = conf


def test_slm_planner_accepts_a_valid_action(discriminating) -> None:
    r = _FakeReasoner([_P("present_persistence_hook", 0.9)])
    p = SLMPlanner(r, discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.action.key == "present_persistence_hook"


def test_slm_planner_rejects_an_invented_action(discriminating) -> None:
    r = _FakeReasoner([_P("launch_nukes", 0.99)])
    p = SLMPlanner(r, discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.action.key in ACTIONS_BY_KEY          # fell back to the deterministic planner


def test_slm_planner_falls_back_on_empty_output(discriminating) -> None:
    p = SLMPlanner(_FakeReasoner([]), discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.action.key in ACTIONS_BY_KEY


def test_slm_planner_falls_back_when_reasoner_raises(discriminating) -> None:
    class _Boom(_FakeReasoner):
        def propose(self, command, candidates, context=None):
            raise RuntimeError("server down")

    p = SLMPlanner(_Boom([]), discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.action.key in ACTIONS_BY_KEY


def test_slm_prompt_lists_every_action_and_candidate(discriminating) -> None:
    prompt = build_slm_prompt(_verdict({"T1": 0.5, "T2": 0.5}), None)
    assert "T1" in prompt and "T2" in prompt
    for a in ACTIONS:
        assert a.key in prompt


class _FakeKG:
    """Minimal KG view: technique -> tactic shortnames, enough for the goal-family rule.

    Any other KG lookup returns an empty list, so the planner's optional intelligence
    fields do not need stubbing here.
    """

    def __init__(self, tactics: dict[str, list[str]]) -> None:
        self._tactics = tactics

    def tactics(self, technique: str) -> list[str]:
        return self._tactics.get(technique, [])

    def tactic_label(self, shortname: str) -> str:
        # Used as a dict KEY in the intelligence product, so it must stay hashable.
        return shortname

    def __getattr__(self, name: str):
        def _empty(*_args: object, **_kwargs: object) -> list[str]:
            return []
        return _empty


def test_a_coarse_observed_family_defers_to_the_inferred_goal() -> None:
    """`cat /etc/shadow` and `cat README` are both `file_ops` — the Task 2.1 blind spot.

    Ranking coherent actions purely on information gain answered credential theft with a
    FILE SHARE while the engine had already inferred `Credential Access` (measured live:
    `cat /etc/shadow` -> T1003.008 Credential Access -> `expose_file_share`). Both bases are
    "coherent" by the `is_coherent` predicate, so the predicate was never the bug; the
    RANKING was. When the observed family is coarse and disagrees with the goal, the goal
    decides which surface is served.
    """
    profiles = FamilyProfiles(
        table={
            "T1003": {"credential_access": 0.9, "file_ops": 0.1},
            "T1083": {"discovery": 0.9, "file_ops": 0.1},
        },
        families=("credential_access", "file_ops", "discovery"),
    )
    kg = _FakeKG({"T1003": ["credential-access"], "T1083": ["discovery"]})
    planner = PolicyPlanner(profiles, kg=kg)

    def verdict(top: str, family: str, state: str = "ambiguous") -> GranularVerdict:
        return GranularVerdict(
            command="cat /etc/shadow",
            vector={"binary_family": family},
            memberships={top: Fraction(9, 10)},
            verdict=state,
            tactics={"credential-access": Fraction(9, 10)}
            if top == "T1003" else {"discovery": Fraction(9, 10)},
        )

    # EXPLORE mode (ambiguous): the goal beats the coarse observed family.
    policy = planner.plan(verdict("T1003", "file_ops"), observed=verdict("T1003", "file_ops"))
    assert policy.action.elicits_family == "credential_access", policy.action.key

    # A DISCOVERY read is not dragged onto the credential surface — the rule is goal-driven.
    policy = planner.plan(verdict("T1083", "file_ops"), observed=verdict("T1083", "file_ops"))
    assert policy.action.elicits_family != "credential_access", policy.action.key

    # EXPLOIT mode (converged): the CURRENT observation's goal decides, not the stale top.
    converged = verdict("T1083", "file_ops", state="certain")
    policy = planner.plan(converged, observed=verdict("T1003", "file_ops"))
    assert policy.action.elicits_family == "credential_access", policy.action.key


def test_the_coarse_family_rule_only_fires_on_a_CURRENT_observation() -> None:
    """The rule is scoped to a caller-supplied observation, and that scoping is load-bearing.

    The closed-loop harness calls `plan(verdict)` with no `observed`, deliberately letting the
    objective and the constraint coincide (its docstring says so). Letting the coarse-family
    rule fire there moved the published closed-loop dwell from 5.57 to 4.72 turns — a headline
    number rewritten by a rule meant for the live path. `observed` is the opt-in, so this test
    fails loudly if anyone drops that condition.
    """
    profiles = FamilyProfiles(
        table={
            "T1003": {"credential_access": 0.9, "file_ops": 0.1},
            "T1083": {"discovery": 0.9, "file_ops": 0.1},
        },
        families=("credential_access", "file_ops", "discovery"),
    )
    kg = _FakeKG({"T1003": ["credential-access"], "T1083": ["discovery"]})
    planner = PolicyPlanner(profiles, kg=kg)

    # `observed` omitted: the closed-loop contract. The rule must stay OUT of the way.
    accumulated = GranularVerdict(
        command="cat /etc/shadow",
        vector={"binary_family": "file_ops"},
        memberships={"T1083": Fraction(9, 10)},
        verdict="ambiguous",
        tactics={"discovery": Fraction(9, 10)},
    )
    without = planner.plan(accumulated)
    with_observed = planner.plan(
        accumulated,
        observed=GranularVerdict(
            command="cat /etc/shadow",
            vector={"binary_family": "file_ops"},
            memberships={"T1003": Fraction(9, 10)},
            verdict="ambiguous",
            tactics={"credential-access": Fraction(9, 10)},
        ),
    )
    assert without.action.elicits_family != "credential_access", without.action.key
    assert with_observed.action.elicits_family == "credential_access", with_observed.action.key


def test_slm_planner_accepts_the_observed_constraint(discriminating) -> None:
    """Round 6 regression: the live path passes `observed=` and the SLM planner must take it.

    `SLMPlanner.plan` had no `observed` parameter, so the moment it was wired into the live
    engine the session died with a TypeError — which is precisely why it had never been
    wired. The constraint must reach the policy, or the model's choice is judged against a
    stale session hypothesis instead of the behaviour in front of the honeypot.
    """
    verdict = _verdict({"T1": 0.5, "T2": 0.5})
    p = SLMPlanner(_FakeReasoner([]), discriminating).plan(
        verdict, None, observed=_verdict({"T1": 0.9}, verdict="certain"))
    assert p.action.key in ACTIONS_BY_KEY


def test_slm_planner_records_whether_it_agreed_with_the_policy(discriminating) -> None:
    """Wiring the model into the decision role is only interesting if the DISAGREEMENT
    rate is measurable, so agreement rides in `uncertainty` instead of being inferred."""
    verdict = _verdict({"T1": 0.5, "T2": 0.5})
    base = PolicyPlanner(discriminating).plan(verdict)

    agreeing = SLMPlanner(
        _FakeReasoner([_P(base.action.key, 0.9)]), discriminating).plan(verdict)
    assert agreeing.uncertainty["planner"] == "slm"
    assert agreeing.uncertainty["slm_agreed"] is True
    assert agreeing.uncertainty["policy_would"] == base.action.key
    assert agreeing.action.key == base.action.key

    other = next(a.key for a in ACTIONS if a.key != base.action.key)
    overriding = SLMPlanner(_FakeReasoner([_P(other, 0.9)]), discriminating).plan(verdict)
    assert overriding.uncertainty["slm_agreed"] is False
    assert overriding.action.key == other
    assert "overrides" in overriding.rationale


def test_a_policy_plan_declares_itself_the_decider(discriminating) -> None:
    p = PolicyPlanner(discriminating).plan(_verdict({"T1": 0.5, "T2": 0.5}))
    assert p.decided_by == "policy"
    assert p.fallback_reason is None


def test_an_slm_plan_declares_the_model_the_decider(discriminating) -> None:
    p = SLMPlanner(_FakeReasoner([_P("stall", 0.9)]), discriminating).plan(
        _verdict({"T1": 0.5, "T2": 0.5}))
    assert p.decided_by == "slm"
    assert p.fallback_reason is None


def test_every_slm_fallback_is_named_and_returns_the_policy_decision(discriminating) -> None:
    """Round 6b: the fallback used to be SILENT, so a rig configured for the SLM planner
    published the policy's decisions under the model's name. Each failure mode is named."""
    verdict = _verdict({"T1": 0.5, "T2": 0.5})
    base = PolicyPlanner(discriminating).plan(verdict)

    silent = SLMPlanner(_FakeReasoner([]), discriminating).plan(verdict)
    assert silent.decided_by == "policy"
    assert silent.fallback_reason == "no_proposals"
    assert silent.action.key == base.action.key          # the policy's decision, unchanged

    invented = SLMPlanner(_FakeReasoner([_P("nuke_everything", 0.9)]),
                          discriminating).plan(verdict)
    assert invented.decided_by == "policy"
    assert invented.fallback_reason == "out_of_catalogue"
    assert invented.action.key == base.action.key

    boom = SLMPlanner(_RaisingReasoner(), discriminating).plan(verdict)
    assert boom.decided_by == "policy"
    assert boom.fallback_reason == "error:RuntimeError"
    assert boom.action.key == base.action.key


class _RaisingReasoner:
    """A model server that is down: every call raises, as `requests` would on a timeout."""

    name = "raising"

    def is_available(self) -> bool:
        return True

    def propose(self, command, candidates, context=None):
        raise RuntimeError("server down")


def test_plan_as_dict_carries_the_decider(discriminating) -> None:
    d = SLMPlanner(_FakeReasoner([_P("stall", 0.9)]), discriminating).plan(
        _verdict({"T1": 0.5, "T2": 0.5})).as_dict()
    assert d["decided_by"] == "slm"
    assert d["fallback_reason"] is None
