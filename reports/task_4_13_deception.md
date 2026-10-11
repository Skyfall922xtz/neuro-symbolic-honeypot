# Task 4.13 — deception metrics and fingerprinting resistance

Generated 2026-10-11T14:52:42+00:00 by `scripts/57_deception_study.py`.

## 1. Fingerprinting resistance

A probe is a command a competent attacker issues early, paired with a predicate for a
reply that **no real system could produce**. `fingerprinting_resistance = 1 - weighted detection confidence` (IJNSA 18(1), 2026).

Two probe families are run. **36 command probes** inspect the reply to a command. **5 transport probes** inspect the text the transport emits *before the first command* — the login banner and the shell prompt. The second family exists because the first is structurally blind to them: a banner is not a command reply, and the old banner announced the honeypot in the very first bytes an attacker saw.

| responder | probes | tells | detection rate | detection confidence | fingerprinting resistance |
|---|---|---|---|---|---|
| VirtualHost (static, no inference) | 41 | 0 | 0.0% | 0.000 | 1.000 |
| live engine (adaptive, granular+KG) | 41 | 0 | 0.0% | 0.000 | 1.000 |

Median detection confidence across responders: **0.000**.

### Probes that fired

| severity | probe | command | reply |
|---|---|---|---|

## 2. Deception metrics

| controller | dwell (turns) | interaction depth | TTP entropy (bits) | distinct TTPs | intelligence yield | deception persistence |
|---|---|---|---|---|---|---|
| family:static (expose_system_inventory) | 3.17 | 1.44 | 5.380 | 60 | 1.352 | 0.0% |
| tactic:static (expose_system_inventory) | 3.67 | 1.46 | 5.376 | 60 | 1.371 | 0.0% |
| family:fixed stall | 3.00 | 1.43 | 5.385 | 60 | 1.336 | 0.0% |
| tactic:fixed stall | 3.00 | 1.43 | 5.385 | 60 | 1.336 | 0.0% |
| family:granular adaptive | 5.57 | 1.53 | 5.380 | 60 | 1.411 | 27.3% |
| tactic:granular adaptive | 4.52 | 1.49 | 5.378 | 60 | 1.383 | 40.3% |

## 3. Cost asymmetry (defender side)

- defender per command: **5.1587 ms** over 36 measured commands (granular + KG, semantic arm off)
- attacker cost model: **absent** — the attacker side needs an LLM attacker, which is Project 3's deliverable, so no ratio is reported

## 4. Timing (Task 4.19)

Timing is the one fingerprinting channel the probe suite cannot cover: a probe inspects a REPLY, and latency is not in the reply. `disk_penalty_ms` is the cost of a disk-touching command over a memory-only one — a *difference*, so a constant transport cost common to both cancels.

| responder | disk penalty (ms) | fastest disk cmd (ms) | CV | tells |
|---|---|---|---|---|
| VirtualHost (static, no inference) | 0.124 | 0.0167 | 0.181 | no_disk_penalty, implausibly_fast_disk_command |
| CONTROL (pays for I/O) | 19.627 | 20.2650 | 0.057 | none |
| live engine (adaptive, granular+KG) | -0.373 | 5.4652 | 0.084 | no_disk_penalty |

The control is the instrument's own check: it sleeps for the disk-touching commands, so it must show a large penalty and **no** tells. If it did not, the metric would be reporting "no disk penalty" for everything and measuring nothing.

## 5. Reading

**Fingerprinting resistance is 1.000 for the static surface and 1.000 for the adaptive one.** The decoy is identified by essentially every probe. Classification quality is irrelevant to an attacker who has already concluded the host is fake, so this is the gate the fidelity work has to clear before any dwell-time or intelligence-yield claim is worth making.

### The two critical tells

`simulated_marker` and `builtin_missing` are in a different category from the rest: they are replies **no real system can produce**, so they cannot be argued away as a minimal container or a permission boundary. `echo` is a shell builtin — it can never be `command not found` — and no kernel prints the word `simulated`. Both are one-line fixes and both are currently in the static reply table.

### Deception persistence is the metric that separates the controllers

Dwell time separates them by a factor of 1.76 (3.17 → 5.57 turns), but **deception persistence separates them absolutely: 0.0% → 27.3%** of sessions reach a high-impact surface (credential store, persistence hook, or lateral path). A fixed surface never reaches one, by construction. This is the cleanest positive result the adaptive policy has, and it is the number the scope's metric set could not express.

**Behavioural entropy does not discriminate.** TTP entropy is ~5.38 bits for every controller, because the techniques named are a property of the frozen corpus rather than of the response policy. Reporting it anyway is the honest thing to do — the metric the 2026 literature recommends is simply not informative on this harness, and that is a finding about the harness.

**Interaction depth is uniformly low** (~1.4-1.5 distinct commands per session). The replay repertoire averages ~1.6 commands per technique, so depth is bounded by the corpus rather than by the honeypot. An attacker that adapts (Project 3) is what would make this metric move.
