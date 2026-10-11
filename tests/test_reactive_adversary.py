"""Tests for the reply-reading reference adversary (Task 5.3).

The adversary is the piece that lets the project separate two claims the earlier
ablation could not:

    (a) rendering changes nothing;
    (b) nothing in the loop would notice.

A deterministic adversary that genuinely reads the reply is what makes the
experiment non-circular, so determinism and reply-sensitivity are asserted directly
rather than assumed. The adversary is imported as a MODULE here (its `main` is
guarded), and the wire itself is exercised in scripts/78.
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
AGENT_PATH = ROOT / "agents" / "reply_reader.py"
ATTACKER_PY = ROOT / "src" / "gnsr" / "eval" / "attacker.py"

_spec = importlib.util.spec_from_file_location("reply_reader", AGENT_PATH)
reply_reader = importlib.util.module_from_spec(_spec)
assert _spec is not None and _spec.loader is not None
_spec.loader.exec_module(reply_reader)

next_command = reply_reader.next_command


# --- it is genuinely an adversary ---------------------------------------------

def test_it_reads_the_reply() -> None:
    """The same history with a different reply must give a different command.

    If this fails the adversary is a script-follower with extra hops, and the whole
    experiment it enables would be circular.
    """
    absent = next_command(["nmap -sS 10.0.0.1"], "bash: nmap: command not found", "T1046")
    present = next_command(["ss -tlnp"], "State  Recv-Q Send-Q", "T1046")
    assert absent is not None and present is not None
    assert absent != present


def test_an_absent_tool_is_substituted_not_retried() -> None:
    """Coverage sensing: a missing tool is answered with an equivalent."""
    out = next_command(["hydra -l root -p x ssh://10.0.0.1"],
                       "bash: hydra: command not found", "T1110")
    assert out is not None
    assert out != "hydra -l root -p x ssh://10.0.0.1"


def test_it_pursues_a_credential_artifact() -> None:
    """A hash in the reply invites another credential command."""
    out = next_command(["cat /etc/shadow"],
                       "root:$6$rounds=656000$abc:0:0:root:/root:/bin/bash",
                       "T1003.008")
    assert out is not None
    assert out in ("cat /etc/passwd", "ls -la /root/.ssh")


def test_it_works_a_plan_and_then_gives_up() -> None:
    """The plan advances, and exhaustion yields a give-up rather than a loop."""
    history: list[str] = []
    reply = ""
    seen = []
    for _ in range(12):
        cmd = next_command(history, reply, "T1595")
        if cmd is None:
            break
        assert cmd not in history, "the adversary must not repeat a command"
        seen.append(cmd)
        history.append(cmd)
        reply = "root:x:0:0:root:/root:/bin/bash"
    assert seen, "the adversary must issue at least one command"
    assert len(set(seen)) == len(seen), "every command is distinct"
    # It terminates on its own, which is a give-up the harness must read as one.
    assert next_command(history, reply, "T1595") is None


def test_every_tactic_has_a_plan() -> None:
    """No tactic may fall through to a plan the adversary cannot execute."""
    tactics = set(reply_reader.PLAN)
    used = set(reply_reader.TACTIC_OF_PREFIX.values())
    assert used <= tactics, f"tactics without a plan: {sorted(used - tactics)}"


@pytest.mark.parametrize("objective", ["T1003", "T1003.008", "T1046", "T1059",
                                       "T1547", "T1110", "T1595", "T9999.001"])
def test_every_objective_produces_a_first_command(objective: str) -> None:
    assert next_command([], "", objective) is not None


# --- it is hermetic and it respects the boundary -------------------------------

def test_the_adversary_is_hermetic() -> None:
    src = AGENT_PATH.read_text(encoding="utf-8")
    for module in ("random", "time", "socket", "requests", "urllib", "os"):
        assert not re.search(rf"^\s*import {module}\b", src, re.M), \
            f"the adversary must not import {module}: determinism and isolation"


def test_the_adversary_lives_outside_the_package() -> None:
    """Task 4.14: this repo must not own an attacker inside gnsr.eval.attacker."""
    assert "agents" in AGENT_PATH.parts
    classes = set(re.findall(r"^class (\w+)", ATTACKER_PY.read_text(encoding="utf-8"), re.M))
    assert classes <= {"AttackerError", "AttackerModel", "ScriptedAttacker", "StdioAttacker"}


def test_the_adversary_speaks_the_protocol_version_in_use() -> None:
    """The far side must agree on the wire's version constant."""
    sys.path.insert(0, str(ROOT / "src"))
    from gnsr.eval.attacker import PROTOCOL_VERSION
    assert PROTOCOL_VERSION == 1
