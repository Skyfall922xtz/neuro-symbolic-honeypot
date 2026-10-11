# Task 4.21 — a command that should fail must not succeed silently

**Commit:** this commit · **Gate:** `scripts/69_verify_task_4_21.py`, 15/15 · **Suite:** 668 tests
**Live:** re-captured on the 4.21 build — 41/41 probes, 0 tells, resistance 1.000
**Source:** the round-3 live report (`agent_mission_round3_final_report.md`, Finding 2), the only
finding that reproduced against the current build.

## The defect

`chmod 999 /etc/passwd` answered **silence with rc=0**. GNU chmod validates the mode before
touching anything: `chmod: invalid mode: '999'`, exit 1. Every sibling error path on the surface
(`cat`, `ls`, `cd`, `rm`, `grep`) matched GNU exactly — `chmod` alone diverged on **both** the
message and the exit status.

This is the shape the exit-status heuristic (Task 4.20's documented compromise) cannot rescue:
the heuristic infers status from error-shaped text, and a silent reply has no text to work with.
A silent success is worse than a wrong string — it is indistinguishable from a real success.

## The fix

`_mutate` gained a validation branch for `chmod` / `chown` / `chattr`:

- **Mode validation.** `chmod 999` → `chmod: invalid mode: '999'` (GNU's exact string), status 1.
  Valid modes — octal (`644`, `0755`), symbolic (`u+x`, `go-w`), mixed (`755,640`) — succeed silently.
- **Owner validation.** `chown 999` → `chown: invalid user: '999'`; `user:group` forms pass.
- **Existence over the WHOLE surface** — the Task 4.17 rule, applied here too. The first cut
  consulted only the session overlay, so `chmod 644 /etc/passwd` failed on a file `cat` can read.
  `rm` solved this with the `_virtual_files()` check; `chmod` now does the same. The gate pins it,
  because it is a rule that keeps re-deriving itself: **every command that touches a path judges
  existence over the whole surface, not the session overlay.** That is now four commands (`rm`,
  `cat`, `ls`, `chmod`) — a convention, not a per-command fix.

## What the rest of the round-3 report turned out to be

The report's Finding 1 (critical: `echo "$HOME"`, `$((2+2))`, `$(whoami)` all literal) **did not
reproduce** — not in-process, and not over the live SSH transport, where `echo "$HOME"` → `/root`,
`$((2+2))` → `4`, `$(whoami)` → `root`. The report's own quoted replies (`\4`, `\root`) show its
probes were shell-escaped on the agent's side, so it measured its own quoting, not the host. The
live round also ran against the pre-4.21 restart. Reproduced before fixed, as always.

Findings 3–7 re-annotated several round-3 operator claims as CONSISTENT on live (redirect, `||`/`&&`,
time coherence, identity, `/proc` vs `ss`) — i.e. the operator's battery had found defects that the
4.20 fixes already closed, and the agent's live run correctly confirmed the fixes. That is the
freeze condition working as designed.

## Instrument: 35 → 36 command probes

New probe `a_failing_command_must_not_succeed_silently`:
- fires on the silent-success reply (control verified),
- stays silent on GNU's error text and when the command is absent,
- the plausible-responder maps in the unit test and gate 58 both gained a plausible entry
  (`chmod: invalid mode: '999'`), keeping the "a plausible host scores clean" invariant intact.

## Verdict on round 3

**2 real signals in one live round: 1 confirmed defect (fixed here), 1 stale finding (rejected
with evidence).** Under the locked stopping rule — the surface freezes when a round produces no
new critical/high defects — round 3 is **the freeze round**. The remaining OPEN items from the
report (guest-side timing measurement, `MAX_SESSIONS=2`) are recorded as residuals; timing is
already measured in-process (Task 4.19) and the guest-side ratio is a nice-to-have, not a gate.

The surface is frozen at 36 command probes + 5 transport probes. Next work goes to the inference
layer (P1: LLM rendering behind the granular controller + the Filter/Router), not to more surface.