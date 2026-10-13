# Part II — The project's own theory

## Chapter 6 — What a honeypot is for, stated precisely

### The defender's asymmetry

A honeypot is a decoy computer. It has no production purpose, so *anything that touches it is
by definition suspicious* — no false positives, unlike an IDS. But the decoy must be attacked
to work, and the attacker must *believe* it long enough to act. Hence the asymmetry that
governs everything else:

> The defender must be **consistent on every channel, every moment**. The attacker needs
> **one tell, once**.

That asymmetry is why this project is obsessed with measurement. A honeypot is not one claim
("it looks like Linux") but a surface of hundreds of small claims (every file, every process,
every timestamp, every error string, every millisecond), and a single contradiction — `ps`
listing a cron daemon while `crontab` answers "command not found" — is enough for a careful
intruder to walk. Chapter 13 is a catalogue of exactly such contradictions, found by real
attackers on this surface.

### The three goods a honeypot produces

1. **Dwell time.** Every turn the attacker spends in the decoy is a turn not spent in
   production, plus a turn of observed behaviour. Measured here in *turns* (commands per
   session) against a scripted attacker; the industry metric is wall-clock seconds against
   real traffic.
2. **Intelligence yield.** What the defender learns: which techniques the attacker uses,
   in what order, toward what objective. The project reports TTPs per session (~1.4) and the
   ATT&CK-labelled candidate set the attacker's behaviour narrows to (57.5% of sessions'
   true technique lands in the candidate set of ~31).
3. **Fingerprinting resistance.** The inverse of the attacker's ability to conclude "this is
   a decoy." Once fingerprinted, the honeypot produces *negative* value: the attacker leaves
   and tells their friends. Measured by a 43-probe suite whose score is
   `1 − weighted detection confidence`; the current frozen surface scores **1.000**.

The third good is the one that constrains the other two, and it is where the project's
research field — 2026 "smart honeypots" — concentrates its effort. Two systematisations
(Bridges et al. 2025; Nyamwaya et al. 2026) agree on the field's centre of gravity: LLM
response generation, and RL/bandit-adaptive responses. They also agree on the evaluation
blockers: the **Data Desert** (99.2% of real honeypot traffic is scanning scripts; median
session length in the wild moved only from 2.96 to 5.83 commands in a large study) and the
**No Target Adversary** problem — the field cannot say who its honeypots are for, and now
answers: *LLM-powered automated attackers*.

That last answer is why this project exists at all. If the target adversary is a
language-model attacker, the honeypot needs (a) a semantic channel robust enough to
*interpret* an attacker whose commands are not on any list, and (b) a deception policy
that reasons about what that attacker is trying to do. The field's proposed answer —
predict the attacker's next steps to *steer* them, with **information gain as the formal
objective** — is precisely the planner in Chapter 10.

### The taxonomy the industry shares

Everything in this project is expressed in **MITRE ATT&CK**: techniques (what the adversary
does — `T1003.008 /etc/passwd and /etc/shadow`), sub-techniques, tactics (the *why* — 14 of
them, from Discovery to Exfiltration), mitigations, and procedures (how real groups used
them). ATT&CK is the honeypot's Rosetta Stone: it lets the defender say "this session is a
credential-access session" in a vocabulary an analyst already uses, and it gives the
knowledge graph in Chapter 8 its shape.

One honest caveat belongs here. The ATT&CK *tactic* projection has a measured base-rate
bias: more techniques carry `discovery` than any other tactic, so a naive vote over the
candidate set labels every command "discovery." The project derives the tactic from the
session's leading *technique* instead — where the belief actually concentrates — and reports
it with a confidence. Classification into ATT&CK is, as the SoK literature says, inherently
hard and partly subjective; pretending otherwise is how honeypots ship lies to their
operators.

## Chapter 7 — The architecture, end to end

### One command's journey

An attacker types a line into a held SSH session. Follow it:

```
 ssh line
    │
    ▼
┌───────────────────┐   one line per turn, ≤512 chars, no real execution anywhere
│ SSH transport     │   (asyncssh server; fingerprint-hardened — Chapter 13)
└────────┬──────────┘
         ▼
┌───────────────────┐
│ LiveSessionEngine │   session state: posture, belief, history, renderer budget
│  .process(line)   │
└────────┬──────────┘
         ▼
┌───────────────────┐
│ Observation       │   the line → 9 coarse condition attributes
│                   │   (primary_binary → 13 families, pipes, paths, args, …)
└───────┬───────────┘
            │
            ▼
┌─────────────────────────────────────────────┐
│ three evidence arms, then a fusion           │
│  ● granular arm  — rough/fuzzy membership    │  → per-technique membership
│    over behaviour granules (Ch. 9)           │
│  ● semantic arm  — bge-m3 cosine retrieval   │  → top technique candidates
│  ● KG             — tactic/mitigation attach │
└───────┬─────────────────────────────────────┘
        ▼
┌───────────────────┐
│ Verdict           │   leading technique, tactic, calibrated confidence,
│ + session belief  │   survivor set; accumulated across turns (recency-decayed)
└───────┬───────────┘
        ▼
┌───────────────────┐
│ PolicyPlanner     │   explore (uncertain): maximise information gain
│                   │   exploit (certain): maximise engagement × consistency
│                   │   under a hard COHERENCE constraint (Ch. 10)
└───────┬───────────┘
        ▼
┌───────────────────┐
│ Deception action  │   expose_file_share / expose_credential_store /
│ (one of 8 + stall)│   expose_shell / offer_network_path / degrade_defences /
│                   │   present_persistence_hook / expose_system_inventory
└───────┬───────────┘
        ▼
┌───────────────────┐
│ VirtualHost       │   a whole fake Ubuntu host as code: files, processes,
│ .render(cmd,act)  │   logs, sockets, clock — mutated by the action BEFORE
│                   │   the reply is produced (the action changes the answer,
│                   │   not only future listings)
└───────┬───────────┘
        ▼
┌───────────────────┐
│ Renderer          │   canned by default; LLM rephrases the canonical reply
│ (Filter/Router)   │   behind the Filter/Router; fallback to canned on any
│                   │   failure (endpoint down, budget blown, refusal, …)
└───────┬──────────┘
        ▼
     ssh reply  (no telemetry, no "simulated" marker — Chapter 13)
```

### The one architectural rule the whole design obeys

> **The language model never decides anything.** It retrieves (semantic arm) and it phrases
> (renderer). Every decision — the technique, the tactic, the posture, the action, the reply
> content — is made by deterministic code over the model's outputs.

This is not modesty; it is measured. The project evaluated putting a small chat model into
the *ranking* path: 5.5 s cold, ~3 s warm per command, and on the canonical credential
command it made the ranking **worse** (it overrode a correct semantic hit with its own
confident wrong answer). Consistent with the ~11% vs ~23% top-1 measurements, the model
belongs in generation, driven by the inference — a publishable division of labour, stated in
the roadmap and enforced by the code shape.

### Failure modes by stage

The table below is the handbook in miniature: every stage has a characteristic failure, and
every one of them has actually happened in this project.

| stage | failure mode | what it looks like when it happens | where handled |
|---|---|---|---|
| transport | library leaks its identity (`AsyncSSH_2.24.1` in the SSH version string) | attacker sees the framework before login | server version pinned; transport probe family |
| session | state lost between turns (fresh engine per connection) | adaptive layer looks dead; 83/83 sessions, turns=1 | held-session driver; brief forbids exec path |
| observation | high-cardinality attribute collapses the partition | every record its own "granule"; classifier looks perfect, generalises not at all | coarsening to 13 families |
| granular | reporting a possibility as a probability | confidence 0.76 against 12.7% accuracy | consensus aggregation; ECE gate |
| semantic | uncalibrated cosine rescaled per query | every confidence exactly 0.500 | fixed affine map on the measured band |
| belief | unweighted sum over all history | a command from ten turns back weighs as much as the last one | recency-decayed temporal posterior |
| planner | objective outranks the constraint | `mimikatz` answered with a file share; stall wins by default | coherence as a hard constraint |
| planner | stale converged hypothesis ignored | credential theft answered with a shell | observed-family deferral (Ch. 10) |
| surface | action only changes future listings | reply to the eliciting command never reflects the decision | render(command, action, …) applies the surface first |
| surface | validated-but-never-applied default | `chmod 999` exits 0 in silence — the shape of success | validate AND apply, or neither |
| renderer | model refuses, truncates, or invents | conversational refusal in a shell reply; cut-off mid-JSON | Filter/Router: sanitise, validate, budget, rate cap |
| instrument | judge cannot see the thing it measures | 19/21 fabrications ruled plausible | calibration on known-answer inputs (Ch. 12) |

Read that table twice. When Part III reports that the surface was "frozen" in October and
then produced 16 findings in five rounds, it is not a contradiction — it is this table,
one row at a time, against a class of attacker nobody had briefed before.
