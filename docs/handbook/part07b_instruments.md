## Chapter 12.5 — The instrument catalogue

Part III's claims rest on a set of instruments. This chapter describes them, because a
reader who wants to trust the numbers needs to know what was measured *and what the
measuring device is*.

### The fingerprinting suite (43 probes)

A probe is a small, adversarial question whose answer should differ between a real host and
a fabrication. Each probe is a predicate over a `Responder` — anything callable that maps a
command to a reply — so the same suite runs against the virtual host, the live engine, an
LLM renderer, or stock Cowrie over real SSH. Three families:

| family | count | what it asks | examples |
|---|---|---|---|
| command | 36 | "can this single command exist on a real host?" | `echo` → command-not-found (a shell *builtin*); `uname -r` returning the full banner; `ls /` showing three files; `ps aux` counting 3 processes |
| transport | 5 | "does the connection itself disclose the decoy?" | the SSH identification string naming a framework; the login banner announcing "simulated"; the root prompt showing `$` instead of `#` |
| cross-command | 2+ | "do two commands contradict each other?" | `ls` advertises a file `cat` denies; `wc -l` ignoring all but its last operand |

Two design rules make the suite worth trusting:

1. **Cross-command probes require both halves of a contradiction.** A responder that merely
   *lacks* a command is never flagged: missing coverage is not inconsistency. This is the
   difference between "we do not implement `crontab`" and "`ps` shows cron and `crontab`
   says it does not exist" — only the second is a tell.
2. **Every run reports a direction.** `fingerprinting_resistance = 1 − weighted detection
   confidence`, with severity weights (critical 4 … low 1) because one critical tell is
   enough for an attacker to walk away. The suite is asserted in both directions: against a
   hand-written plausible host it reports 0/14 (resistance 1.000), against the pre-fix
   surface it still catches the known tells (0.78 detection). **A suite that fires on
   everything is indistinguishable from a stealthy honeypot** — hence the control.

### The deception metrics

From the 2026 telemetry literature (IJNSA), computed over session records:

| metric | definition here | current reading |
|---|---|---|
| dwell time | commands until disengagement (turns, scripted attacker) | 5.57 adaptive vs 3.17 static / 3.00 stall |
| interaction depth | distinct commands per session | ~1.4–1.5 — **bounded by the corpus**, not by policy: the replay repertoire averages 1.6 commands per technique. Only an adaptive attacker moves it |
| TTP entropy | entropy over techniques named | ~5.38 bits for **every** controller — a property of the frozen corpus, not the policy. A metric that answers the same thing in every arm is not a measurement, and the report says so rather than letting a dead channel manufacture a result |
| intelligence yield | TTPs correctly identified per session | 1.411 adaptive vs 1.336 static |
| deception persistence | sessions reaching a high-impact action | 0.0% fixed/stall → **27.3%** adaptive (40.3% under tactic coherence) — the cleanest positive result the adaptive policy has |
| fingerprinting resistance | above | 1.000 on the frozen surface |
| cost asymmetry | defender cost per interaction vs attacker cost | defender side only (5.2 ms/command); the attacker model is declared **absent** — a fabricated ratio would be worse than a missing one |

### The calibration instruments

Expected calibration error (bins of stated confidence vs observed accuracy), Brier score
(mean squared error of the probabilities), AURC (area under the risk–coverage curve),
selective accuracy at coverage, and seeded 1,000-resample bootstrap intervals on every
headline number. The rule the calibration chapter exists to enforce: **an ECE without a
discrimination metric is not citable** — a constant predictor is perfectly calibrated and
useless, so the gate asserts that the belief's bins separate (lowest bin 7.2% accurate at
0.086 stated; highest 57.9% at 0.328).

### The gates as instruments

Finally, the gates themselves are instruments and are audited like any other:

- a gate that breaks when the instrument improves is measuring the instrument (probe counts
  grew, fixed control rates tripped — the fix was absolute counts of tells plus named
  probes, never a rate over a changing denominator);
- a gate that greps source text for forbidden phrases fires on the code's own comments
  explaining the fix — the fix is structural assertions (import graphs via `ast`, string
  literals for "the old reply is gone");
- a fake for a dataclass that *constructs* the dataclass breaks the day the dataclass grows
  a field;
- and the exit codes separate **fatal** (no usable instrument) from **recorded weakness**
  (the default judge is unfit) — so CI never pressures anyone into weakening a floor to
  make a light go green.

> **Rule — derive, do not maintain.** Any artifact that must track a growing set is
> generated from that set. The live battery fell behind the probe suite twice by hand before
> it was derived; the digest of the default-path artifact is asserted in a gate so a silent
> change fails loudly. Both rules exist because both failure modes actually happened here.
