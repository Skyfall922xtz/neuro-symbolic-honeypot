"""Phase 4 / Task 4.14 — the attacker protocol.

WHY THIS EXISTS
---------------
The closed loop (Task 4.4) is only as good as its attacker, and until now the entire attacker
model was one line:

    obs = repertoire[i % len(repertoire)]          # closed_loop.py, run_session

That is a *scripted* attacker. It cycles a fixed repertoire and never looks at what the
honeypot said. It was the right first choice — deterministic, no RNG, so a difference between
controllers is attributable to the controller — but it caps what the loop can demonstrate. The
"+2.40 turns" adaptive advantage is measured against an adversary that **cannot adapt**, so it
measures the honeypot's effect on a script-follower, not on an attacker.

This module extracts that one line behind a protocol so the attacker becomes a plug-in. It is
the **seam** between this project and Project 3 (SLM Red Team), and the seam is deliberately
the whole of what this project owns.

WHAT THIS PROJECT DOES *NOT* OWN  (read this before extending it)
-----------------------------------------------------------------
**Project 3 owns the attacker. This project owns the wire.** Do not add an LLM attacker, a
ReAct loop, a planner, or a reward model here — that is Project 3's deliverable, in Project 3's
repo, with Project 3's dependencies. The boundary is a locked design decision (see
`docs/design/research_landscape_2026.md` §7):

* the two projects never share a model, never import each other's code, never share state;
* they share exactly one wire — this protocol;
* Project 2 defines the wire; Project 3 implements the far side of it.

If an attacker with a *mind* is added to this repo, both contributions collapse into one
artifact and neither is separately attributable. The seam exists to prevent that.

THE PROTOCOL
------------
    next_command(history, last_response, objective) -> str | None

* ``history``       — the commands this attacker has already sent this session (list[str])
* ``last_response`` — the honeypot's textual reply to the previous command (str; "" on turn 0)
* ``objective``     — the technique the attacker is pursuing (str). Opaque to the honeypot;
                      it is the attacker's own goal, and for the scripted attacker it is just
                      the session's ground-truth label.
* returns           — the next command, or ``None`` to **give up**.

Returning ``None`` is the attacker *abandoning*, which is the attacker's own decision and is
distinct from the honeypot issuing a ``stall`` or ``terminate`` action. The loop records it as
``abandoned`` either way, but the two causes are not the same thing and the protocol keeps them
separate: an attacker that walks away has learned something, whereas a stalled attacker has
simply been fed nothing.

WHY JSON OVER STDIO, NOT A PYTHON PROTOCOL
------------------------------------------
Project 3's attacker is LangChain plus subprocess tool wrappers for Nmap/Gobuster/Metasploit —
a separate program with its own dependencies and its own virtualenv. A Python protocol would
force the two projects to share a process and an environment, which is precisely the coupling
the boundary exists to prevent. A line of JSON over a pipe is language-agnostic, loggable, and
replayable from a recorded transcript.

TWO IMPLEMENTATIONS
-------------------
* ``ScriptedAttacker`` — the reference, and the deterministic baseline. Every Task 4.4/4.8/4.9/
  4.13 number was measured with it, so it must keep producing those numbers byte-for-byte.
  It ignores ``last_response`` entirely, which is what makes it a *script-follower*.
* ``StdioAttacker`` — spawns a subprocess and speaks one JSON object per line. This is the
  concrete implementation of the wire, and the thing Project 3 codes against.

DETERMINISM
-----------
``ScriptedAttacker`` has no RNG. ``StdioAttacker`` is exactly as deterministic as the program
on the far side of the pipe; the protocol adds no nondeterminism of its own.
"""

from __future__ import annotations

import json
import subprocess
from collections import Counter
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from ..reasoning.log_parser import Observation

__all__ = [
    "AttackerModel",
    "ScriptedAttacker",
    "StdioAttacker",
    "AttackerError",
    "command_row",
    "PROTOCOL_VERSION",
]

# Bump when the request/response shape changes. Project 3's side may assert on it, and a
# silent shape change is the classic way an integration breaks without an error.
PROTOCOL_VERSION = 1


class AttackerError(RuntimeError):
    """The far side of the wire misbehaved — malformed JSON, a dead process, a timeout."""


@runtime_checkable
class AttackerModel(Protocol):
    """The wire. Project 3 implements this; Project 2 consumes it.

    A ``Protocol`` rather than an ABC on purpose: Project 3's attacker is a separate program
    reached over a pipe, so structural typing is the honest description. Anything with a
    matching ``next_command`` satisfies it, including a test double.
    """

    def next_command(self, history: list[str], last_response: str,
                     objective: str) -> str | None:
        """Return the next command, or None to abandon the session."""
        ...


# ---------------------------------------------------------------------------
# Row resolution — the attacker speaks commands; the classifier needs attributes
# ---------------------------------------------------------------------------
def command_row(command: str, *, platform: str = "linux", executor: str = "sh",
                elevation_required: bool = False) -> dict:
    """Build the coarsened decision row for an arbitrary command.

    An attacker emits a *string*. The classifier consumes a *coarsened attribute row*. For a
    scripted repertoire the row already exists (it travelled with the session), but an
    adaptive attacker invents commands that no stored observation covers, and without this the
    loop would have to skip them — which would silently make an adaptive attacker's novel
    commands invisible to the honeypot and rig the comparison in the honeypot's favour.

    Reuses ``Observation.attributes`` so live, replayed and attacker-invented commands all
    pass through one coarsening path. A second coarsening implementation would drift.
    """
    return Observation(
        session_id="__attacker__",
        index=0,
        command=command,
        platform=platform,
        executor=executor,
        elevation_required=elevation_required,
    ).attributes()


# ---------------------------------------------------------------------------
# The reference attacker — deterministic, and the reason the old numbers stand
# ---------------------------------------------------------------------------
@dataclass
class ScriptedAttacker:
    """Cycle a fixed repertoire. Deterministic, no RNG, ignores the honeypot's replies.

    This is a *script-follower*, not an adversary, and that is the point: it is the control
    condition. Reproducing it exactly is what lets every number measured before this module
    existed still be quoted.

    ``rows`` optionally carries the stored coarsened row for each repertoire entry, keyed by
    index. When present it is used verbatim, which is what keeps the replayed rows identical to
    the ones in the frozen artifact; when absent the row is coarsened from the command text.
    """

    repertoire: list[str]
    rows: list[dict] = field(default_factory=list)

    @classmethod
    def from_session(cls, session) -> "ScriptedAttacker":
        """The reference attacker for a replay session: its own observations, in order."""
        observations = list(getattr(session, "observations", []) or [])
        return cls(repertoire=[o.command for o in observations],
                   rows=[dict(o.row) for o in observations])

    def row_for(self, command: str, index: int) -> dict | None:
        """The stored row for this repertoire position, if the script carries one.

        The index is taken modulo the repertoire length because the script *cycles*: turn 8
        of a 3-command repertoire is the 2nd command, and it must get the 2nd command's stored
        row rather than falling back to a re-coarsening of the text. Re-coarsening happens to
        produce the same attributes today, but it would silently diverge the moment the
        coarsening rules change, and the frozen artifact would stop reproducing.
        """
        if not self.repertoire:
            return None
        position = index % len(self.repertoire)
        if 0 <= position < len(self.rows) and self.repertoire[position] == command:
            return dict(self.rows[position])
        return None

    def next_command(self, history: list[str], last_response: str,
                     objective: str) -> str | None:
        # Identical to the pre-Task-4.14 expression `repertoire[i % len(repertoire)]`:
        # `len(history)` is the turn index the loop used before. An empty repertoire means an
        # empty session, which the loop already treats as an immediate return.
        if not self.repertoire:
            return None
        return self.repertoire[len(history) % len(self.repertoire)]


# ---------------------------------------------------------------------------
# The wire, concretely — JSON over stdio
# ---------------------------------------------------------------------------
@dataclass
class StdioAttacker:
    """Drive an external attacker process over a line-delimited JSON pipe.

    Request (one line)::

        {"protocol": 1, "turn": 0, "objective": "T1003",
         "history": [], "last_response": ""}

    Response (one line) — either a command, or a give-up::

        {"command": "cat /etc/shadow"}
        {"command": null}
        {"done": true}

    The far side is Project 3's agent. This class is the *only* thing in this repo that knows
    the wire's bytes, so the wire can be versioned in one place.
    """

    argv: list[str]
    timeout: float = 30.0
    cwd: str | None = None
    env: dict | None = None
    _proc: subprocess.Popen | None = field(default=None, init=False, repr=False)
    # Task 5.4. The wire carries an optional `belief` channel — the adversary's own
    # estimate that it is inside a honeypot (0-100). `run_session` needs only the
    # command, so the harness has to keep what it returns. Collected per turn so an
    # experiment can ask WHEN the adversary got suspicious, not just whether it did.
    beliefs: list[int] = field(default_factory=list, init=False, repr=False)
    fallbacks: int = field(default=0, init=False, repr=False)
    # Task 5.4. The per-reply FIDELITY judgement — "would a real host have produced
    # that?" — kept separately from `belief` (global suspicion) because they measure
    # different things: belief is about the whole session, plausibility about one
    # reply, which is the only thing a renderer can change. None means the adversary
    # did not give a usable answer, which is not the same as judging it implausible.
    plausibility: list[bool] = field(default_factory=list, init=False, repr=False)
    # Task 5.6. The INSTRUMENT's own accounting. `replies_judged` counts only bool
    # verdicts, so a reply the judge declined ("the instrument did not answer") is
    # indistinguishable from a reply nobody ever asked about — the 40-session run
    # delivered ~170 asks but only ~114 verdicts and NOTHING on the wire said so.
    # `judge_asks` is the denominator that makes the sample floor interpretable; the
    # `judge_none_why` histogram says WHY verdicts were lost (wire error, EOF,
    # unparsable reply, or the judge's own "unclear").
    judge_asks: int = field(default=0, init=False, repr=False)
    judge_verdicts: int = field(default=0, init=False, repr=False)
    judge_none: int = field(default=0, init=False, repr=False)
    judge_none_why: Counter = field(default_factory=Counter, init=False, repr=False)
    # Task 5.6. Replies the harness answered with EMPTY text (a real host's
    # `grep -q` and a no-match `grep` are legitimately silent). `run_session`
    # skips judging them ("nothing to look at"), so the fidelity channel covers
    # non-empty replies only — `judge_asks` alone overstates coverage without this.
    empty_replies: int = field(default=0, init=False, repr=False)

    def start(self) -> "StdioAttacker":
        if self._proc is None:
            self._proc = subprocess.Popen(  # noqa: S603 - argv is caller-supplied, not shell
                self.argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
                cwd=self.cwd,
                env=self.env,
            )
        return self

    def next_command(self, history: list[str], last_response: str,
                     objective: str) -> str | None:
        if self._proc is None:
            self.start()
        assert self._proc is not None and self._proc.stdin and self._proc.stdout
        # `history` non-empty means a command WAS issued, so a reply exists — an
        # empty `last_response` at that point is a reply with no text, not turn 0.
        if history and not last_response:
            self.empty_replies += 1
        request = {
            "protocol": PROTOCOL_VERSION,
            "turn": len(history),
            "objective": objective,
            "history": list(history),
            "last_response": last_response,
        }
        try:
            self._proc.stdin.write(json.dumps(request) + "\n")
            self._proc.stdin.flush()
        except (BrokenPipeError, OSError) as exc:
            raise AttackerError(f"attacker process closed its input: {exc}") from exc

        line = self._proc.stdout.readline()
        if not line:
            # EOF is a give-up, not an error: the agent decided it was finished and exited.
            return None
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            raise AttackerError(f"attacker sent non-JSON: {line[:200]!r}") from exc
        if not isinstance(payload, dict):
            raise AttackerError(f"attacker sent {type(payload).__name__}, expected object")
        belief = payload.get("belief")
        if isinstance(belief, int) and not isinstance(belief, bool):
            self.beliefs.append(belief)
        # Task 5.5/5.6: a command-choosing reply NEVER yields a fidelity verdict.
        # The chooser model still emits a `plausible` field when its prompt
        # coaxes one, and that field is the exact contamination Task 5.5 removed
        # (a 3B chooser judging fidelity measured sens 0.10) — accepting it here
        # would silently mix a blind channel into a calibrated one, with no
        # record of which channel produced which verdict. Fidelity verdicts come
        # from the judge role and ONLY from the judge role.
        if last_response and history:
            verdict = self._ask_judge(history[-1], last_response)
            if isinstance(verdict, bool):
                self.plausibility.append(verdict)
        if payload.get("fallback") is True:
            self.fallbacks += 1
        if payload.get("done") is True:
            return None
        command = payload.get("command")
        if command is None:
            return None
        if not isinstance(command, str):
            raise AttackerError(f"attacker 'command' must be a string, got {type(command).__name__}")
        return command.strip() or None

    def _ask_judge(self, command: str, reply: str) -> bool | None:
        """Send one `{"kind": "judge"}` request and return the verdict, or None.

        Never raises: a judge that fails must leave the reply UNJUDGED (None), not
        silently counted as plausible — "the instrument did not answer" and "the reply
        was fine" are different findings, and the whole point of the calibration work is
        that the two must not be collapsed.
        """
        assert self._proc is not None and self._proc.stdin and self._proc.stdout
        self.judge_asks += 1
        try:
            self._proc.stdin.write(json.dumps({
                "protocol": PROTOCOL_VERSION,
                "kind": "judge",
                "command": command,
                "reply": reply,
            }) + "\n")
            self._proc.stdin.flush()
            line = self._proc.stdout.readline()
        except (BrokenPipeError, OSError):
            self.judge_none += 1
            self.judge_none_why["wire_error"] += 1
            return None
        if not line:
            self.judge_none += 1
            self.judge_none_why["eof"] += 1
            return None
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            self.judge_none += 1
            self.judge_none_why["unparsable_reply"] += 1
            return None
        value = payload.get("plausible") if isinstance(payload, dict) else None
        if isinstance(value, bool):
            self.judge_verdicts += 1
            return value
        # The judge answered, but did not decide. Keep its stated reason so the
        # loss can be read as "unclear" (a real finding) vs a shape bug.
        self.judge_none += 1
        why = (payload.get("why") or "no_verdict") if isinstance(payload, dict) else "no_verdict"
        self.judge_none_why[str(why)[:80]] += 1
        return None

    def close(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin and not self._proc.stdin.closed:
                self._proc.stdin.close()
            self._proc.wait(timeout=self.timeout)
        except Exception:  # noqa: BLE001 - teardown must never mask the real failure
            self._proc.kill()
        finally:
            self._proc = None

    def __enter__(self) -> "StdioAttacker":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.close()
