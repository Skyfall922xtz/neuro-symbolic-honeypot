# AI-driven smart honeypots — 2026 state of the art, and where this project sits

Written 2026-10-11. Purpose: establish what the field is actually doing in 2026, and
answer honestly whether this project is minimal. Short answer: the *inference* layer here
is ahead of the field, the *generation* layer is behind it, and the field has published its
own roadmap that this project is already halfway down.

> **Revision 2 (same day).** Two errors in revision 1 are corrected here. (a) The claim that
> this project measures "no deception metric at all" was **false** — the scope's Task 4.4
> metric set is complete and computed in `closed_loop.json`; §4.4 now carries the mapping.
> (b) Revision 1 recommended adding an **AI attacker agent** to Project 2. That was
> **out of scope** — the attacker belongs to Project 3, and Phase 4's locked decision was
> "deterministic replay harness, not real attackers". The recommendation is withdrawn and
> replaced by the protocol interlock in §6.1.

---

## 1. The field has just consolidated itself — twice

Two systematizations of knowledge landed within eight months, which is a sign the area has
crossed from scattered papers into a recognised subfield.

| | **SoK: Honeypots & LLMs** | **SoK: Intelligent interactive honeypots** |
|---|---|---|
| Authors | Bridges, Mitchell, Muñoz, Henriksson (AI Sweden / Volvo Group) | Nyamwaya, Khorsandroo, Abdelsalam, Bertino (incl. Purdue) |
| Venue | arXiv:2510.25939, Oct 2025 | *Computer Science Review* 63(A), 2026 |
| Scope | LLM-powered honeypots: detection vectors, canonical architecture, evaluation | AI-driven interactive honeypots generally; taxonomy linking **interaction level to Cyber Kill Chain stage** |
| Headline | LLM honeypots give only "incremental" gains so far; the real prize is the **autonomous self-improving deception loop** | Field lacks scalability, dataset diversity and **standardised evaluation** |

Both independently arrive at the same conclusion, and it is the sentence that matters for
this project:

> "given the ability to label an attacker's tactics automatically, **real-time prediction of
> the attacker's next steps** can be trained and integrated to assist the honeypot in
> changing its simulation state to **steer the attacker** into revealing new tools."
> — Bridges et al., §V-D

> "a metric like **information gain**, based on the novelty of observed attack sequences
> compared to historical data, could quantify the honeypot's effectiveness … These new,
> quantifiable metrics can then serve as a **formal objective function for optimization
> algorithms (e.g., Reinforcement Learning or prompt optimization)**."
> — Bridges et al., §V-D

That is a description of `PolicyPlanner` — which already ranks actions by information gain
under a coherence constraint — and of the ATT&CK-grounded intent inference behind it. The
SoK proposes it as future work; this repo implements a deterministic version of it. That is
the strongest positioning available, and it is worth saying plainly.

The second SoK adds the framing to publish under: **interaction level ↔ Cyber Kill Chain
stage**. This project's claim becomes "granular reasoning that maps observed behaviour onto
kill-chain stage in real time", which is a taxonomy the field has already agreed on.

---

## 2. Four families of approach

### 2.1 LLM response generation (the mainstream)

Pass the attacker's command to a language model, return its output as the shell response.

- **LLMHoney** (arXiv:2509.01463, Sep 2025) — the closest published system to this project's
  transport. Real-time SSH honeypot, 138 representative Linux commands, 13 model variants
  from 0.36B to 3.8B parameters plus Gemini. A **dictionary-backed virtual filesystem
  handles common commands** and the LLM is invoked only for novel input, to control latency.
  Mean latency ≈3 s. Evaluated with exact-match, cosine, Jaro-Winkler, Levenshtein and BLEU.
  Reported failure mode: smaller models "produce incorrect or out-of-character outputs".
- **LLMHoney-RT** (Springer, 2026) — a follow-up aimed squarely at the latency problem.
- **GenPot** (*Applied Intelligence*, 2026) — fine-tuned LLM honeypot spanning **command-line,
  API and dynamic web** surfaces; claims reproducible and highly scalable deployment.
  Open source: `github.com/antoniol00/GenPot`.
- **LLM Honeypot** (arXiv:2409.08234) — the early reference point.

This is where nearly all the engineering effort has gone. It is also the layer this project
**does not have** — the `VirtualHost` is a static allowlist table.

### 2.2 Reinforcement learning / bandits (the adaptive-response line)

Formulate attacker↔honeypot interaction as an MDP and learn the response policy.

- **HoneyIoT** (arXiv:2305.06430) — adaptive high-interaction IoT honeypot; the interaction is
  modelled as an MDP and the policy learned rather than scripted.
- **RL-Driven Honeypots: Tactic-Based Defense for ICS** (2026) — embeds RL in an ICS honeypot;
  the reward is explicitly **tactic-based**.
- **Cloud-Deployed Adaptive SSH Honeypot with RL** (IEEE, 2026) — Q-learning over SSH, cloud
  deployment.
- **ADAPT** (Putrevu, Sood, Chattopadhyay; *ACM DTRAP* 5(3), 2024) — adaptive camouflage
  deception orchestration against three named APT groups.
- **HoneyGAN** (arXiv:2407.07292, 2024) — GAN-generated honeypot artefacts.

This is the line this project is philosophically closest to: adaptive response driven by an
objective. The difference is that our policy is a **deterministic planner over a calibrated
belief**, not a learned one — cheaper to verify, weaker at scale.

### 2.3 Deception-orchestration and realism

- **HoneyFactory** (*Electronics* 13(2), 2024) — container-based honeynet with a formal
  "deception stage" model.
- **ERDH / T-Pot** (IJNSA 18(1), Jan 2026) — see §4; the strongest published *causal* evidence
  that realism changes attacker behaviour.
- **NIST SP 800-160 Vol. 2** — deception recognised as a resilience technique, with
  *anticipate / withstand / recover / adapt* objectives that honeypot metrics now map onto.

### 2.4 Log analysis → ATT&CK labelling → automated intelligence

- **LogPrécis** (Boffa et al.) — LLM-based automated mapping of honeypot logs to **MITRE
  ATT&CK** tactics. The SoK calls this the "Semantic Leap". It is still a proof-of-concept,
  bottlenecked by the absence of large, well-labelled datasets.
- The SoK flags **ATT&CK mapping as inherently difficult and subjective** and suggests the
  field may need a better taxonomy.

This is the part this project overlaps with most directly, and the SoK's criticism —
"the current state-of-the-art … is a proof-of-concept, limited by the lack of large-scale,
well-labelled datasets" — is exactly the gap that a deterministic, reproducible ATT&CK
labelling pipeline (this repo's Phase 2/3) addresses. The field is hand-labelling and
prompting; this repo has a frozen 1,878-record labelled corpus and a measured classifier.

---

## 3. The canonical architecture the field converged on

Bridges et al. synthesise a canonical LLM-honeypot architecture. Mapped against this repo:

| Component (SoK Figure 1) | Role | This project |
|---|---|---|
| Attacker-facing server | SSH/HTTP transport mimicry | ✅ `ssh_server.py` (AsyncSSH) + Cowrie backend |
| **Filter / Router** | prompt-injection, DoS, **Denial-of-Wallet** defence; cache | ❌ absent (no LLM ⇒ no injection surface yet) |
| Deterministic responder | fast path for common commands | ✅ `VirtualHost` (but it is the *only* path) |
| Prompt creator | context-aware prompting | ❌ n/a |
| **System state manager** | track virtual-environment mutations | ✅ `VirtualHost.exposures` / `render()` |
| **Session history curator** | prune history for context limits | ✅ `TemporalIntent` recency posterior |
| LLM engine | generation | ❌ absent by measurement (Task 4.3) |
| Honeypot data store | interaction logging | ✅ JSONL + SQLite-ish event hub, dashboard |
| **Inference / tactic labelling** | what is the attacker doing | ✅✅ granular + semantic + KG, **calibrated** |
| **Policy / objective** | what should we do about it | ✅✅ information gain under coherence constraint |

The SoK adds: *"no comprehensive, easily configurable architecture that implements all these
features exists as open source. This is a direct engineering gap hindering reproducible
research."* That is the opening for the open-source scaffolding that is currently deferred.

---

## 4. How the field evaluates — and what it measures that we do not

Two evaluation frameworks landed in 2026 and both are more mature than "response similarity
on fixed commands", which Honeyval explicitly criticises.

### 4.1 Honeyval (arXiv:2605.29963, May 2026) — ETH Zurich + Google + Google DeepMind

Replaces scripted attackers with **AI hacking agents** (`Claude Code`, `Gemini CLI`, a ReAct
agent) against **16 real backend applications**, plus two *control tasks* to baseline the
attacker's and the honeypot's capabilities independently. Metrics: **interaction length**,
**running cost asymmetry**, **latency**, **honeypot detection rate** (TPR, with the agent's
FPR measured on real apps as a control).

Headline results: LLM honeypots produce **≈3× longer interactions** than rule-based baselines
(e.g. Claude Code: 133.6 requests vs 39.7), are **detected far less often**, and on average
keep a **running-cost advantage** over the attacking agent. Also observed: counter-offensive
configurations trade detection risk for longer engagement.

### 4.2 Telemetry-based deception metrics (IJNSA 18(1), Jan 2026)

Proposes a reproducible metric suite derived from honeypot telemetry, validated by a
**controlled parallel cloud deployment** (baseline T-Pot vs an Enhanced Realism-Driven
Honeynet, same region, identical config, same window):

| Metric | Definition |
|---|---|
| **Dwell time** | session initiation → disengagement |
| **Interaction depth** | distinct attacker actions per session |
| **Behavioral diversity** | entropy over command categories, **TTPs**, malware families |
| **Fingerprinting resistance** | inverse of detection by the **Checkpot** tool |
| **Deception persistence** | fraction of sessions escalating to higher-impact actions |

Results: baseline T-Pot attracted 150,000+ attacks in three weeks with **mean dwell time under
five seconds** and 1–2 commands per session; the realistic build got **+50% attacks in 24 h**,
dwell time from **seconds to minutes**, and **+50% malware diversity**. Mapped onto NIST
SP 800-160 Vol. 2 objectives.

### 4.3 The field's own verdict on its evaluation

The SoK names two blockers:

1. **"The Data Desert"** — real traffic is overwhelmingly low-sophistication. Guan et al.'s
   in-the-wild study moved average session length from **2.96 to only 5.83 commands**, with
   **99.2% of all activity being scanning scripts**; Wang et al. found only **0.58% and 0.048%**
   of connections produced a valid post-login session. Conclusion: you cannot measure progress
   against sophisticated attackers from live traffic.
2. **"No Target Adversary"** — the field cannot say who the honeypot is for. The SoK's answer:
   **not skilled humans, but LLM-powered automated attackers**, and it calls for a
   *dynamic adversarial research ecosystem* where AI attackers and honeypots co-evolve.

### 4.4 What of this we already do, and what we do not

An earlier draft of this document claimed this project measures "no deception metric at
all". **That was wrong**, and the correction matters because it changes how much work is
actually left. The scope's Task 4.4 already specified a deception metric set, and the
closed-loop harness already computes it. `data/processed/closed_loop.json` carries, per
controller: `mean_dwell_turns`, `mean_intelligence_yield`, `completion_rate`,
`abandon_rate`, `mean_final_suspicion`, `mean_candidate_reduction` (TTPs per session),
`mean_uncertainty_reduction` and `mean_final_survivors`.

| Scope Task 4.4 metric | Status |
|---|---|
| TTP classification accuracy | ✅ Task 4.3 ablation, matched budgets, closed label space |
| Uncertainty / ambiguity handling | ✅ uncertainty reduction, contradiction rate, Task 4.7 calibration |
| Attacker dwell time | ✅ `mean_dwell_turns` (5.57 adaptive vs 3.00 stall vs 3.17 static) |
| Intelligence yield | ✅ `mean_intelligence_yield` (1.411 vs 1.336) |
| TTPs captured per session | ✅ candidate reduction + final survivors |
| Response latency | ✅ ~75 ms live, per-turn `latency_ms` |
| Computational overhead | ✅ Task 4.5 overhead ratios |

So the scope's own deception metrics are **complete**. The honest caveats are two: dwell
time is measured in **turns against a scripted attacker**, not wall-clock seconds against
real traffic as IJNSA does; and the attacker does not choose its own commands.

What the 2026 literature measures that we do **not** is the narrower list below —
behavioural entropy over TTPs, **fingerprinting resistance** (Checkpot), **cost asymmetry**,
and the agent's **detection rate**. Those four are the genuine "production grade"
additions, and they are cheap because the harness already exists.

---

## 5. Honest scorecard

**Ahead of the reviewed literature:**

1. **Calibrated confidence with bootstrap intervals.** Not one reviewed system reports ECE or
   confidence intervals. Honeyval measures the *agent's* detection FPR; nobody measures the
   honeypot classifier's calibration. Task 4.7's consensus-vs-possibility result (ECE 0.022 vs
   0.632) is, as far as this review can tell, unpublished territory.
2. **Explainability.** Granular membership vectors, survivor sets, matched granules, and the
   ATT&CK tactic projection are inspectable. LLM honeypots are black boxes whose failure mode
   is "hallucinated output".
3. **Evaluation discipline.** Matched candidate budgets, closed label spaces, seeded bootstrap
   CIs, frozen splits, and two explicitly-labelled coherence criteria — including the
   *admission* that one of them is circular. This is stricter than the "response similarity on
   fixed commands" that Honeyval criticises.
4. **Deterministic, reproducible, contained.** No live exposure, no GPU dependence for the
   core path, `pytest`-gated.
5. **The objective the SoK asks for, already implemented.** Information gain as the policy
   objective with coherence as a hard constraint.

**Behind:**

1. No LLM response generation (the field's centre of gravity).
2. **No AI attacker** — but this is **Project 3's deliverable, not a gap in Project 2.** The
   scope's architecture diagram takes `ATTACKER` as an external input, and Phase 4's locked
   decision was explicitly "deterministic replay harness, not real attackers". See §6.1.
3. Deception metrics limited to the scope's Task 4.4 set (§4.4): no behavioural entropy,
   no fingerprinting resistance, no cost asymmetry, no detection rate.
4. No detection/fingerprinting measurement (Checkpot).
5. No cost-asymmetry accounting (Honeyval's key defender-side metric).
6. No Filter/Router — a "critical component" if an LLM is added (prompt injection, DoS,
   **Denial-of-Wallet**).
7. No learned policy — the objective exists but is not optimised.
8. Weak simulation of dynamic/interactive commands (`top`, `vim`) and outbound network
   actions — the SoK's three recurring unsolved simulation failures, and all three are
   visible in `VirtualHost` today.
9. No human user study (the deceptiveness leg of the evaluation triad).

---

## 6. What "production grade" actually requires

Ordered by credibility gained per unit of effort, and scoped to **Project 2 only**.

### 6.1 The Project 2 ↔ Project 3 boundary (decided, not to be crossed)

Project 3 is the **SLM Red Team**: a fine-tuned local SLM wrapped in a ReAct tool-calling
agent (Nmap / Gobuster / Metasploit) against Metasploitable 2 and DVWA, evaluated on CVE
coverage and tool-call efficiency. That is the portfolio's offensive half, and it owns the
attacker.

**Project 2 must not build an attacker.** Doing so would duplicate Project 3, contradict
Phase 4's locked decision ("deterministic replay harness, not real attackers"), and leave
both projects with a weaker claim. An earlier draft of this document recommended adding one;
that recommendation is withdrawn.

What Project 2 owns is the **seam**. Today the attacker's command choice is a hard-coded
line inside `run_session`:

```python
obs = repertoire[i % len(repertoire)]        # closed_loop.py:388
```

That line is the entire attacker model. The right move is to extract it behind a protocol —
`AttackerModel.next_command(history, last_response, objective) -> str | None` — with the
current cycling script as the deterministic reference implementation. Project 3 then
implements the same protocol with its SLM agent and drops in unchanged.

This is worth more than it looks. The SoK's central recommendation is a **dynamic
adversarial research ecosystem** where LLM attackers and honeypots co-evolve, and it names
the "No Target Adversary" problem as a blocker for the whole field. **Projects 2 and 3
jointly are that ecosystem** — the defender supplies the calibrated inference and the
information-gain objective, the attacker supplies the adaptive adversary, and the frozen
protocol between them is what makes the result reproducible. That is the portfolio's
strongest single claim, and it costs one interface.

### 6.2 P0 — Close the metric gap (cheap, uses the existing harness)

1. Add the four metrics the scope does not cover: **behavioural entropy over TTPs**,
   **fingerprinting resistance**, **cost asymmetry**, **detection rate** — over the existing
   replay and closed-loop harness.
2. Run **Checkpot** against the SSH honeypot on loopback. This needs no VM. If we are
   trivially detectable, that is a publishable finding, not a failure to hide.
3. Report wall-clock dwell time alongside the turn-based figure, to match the IJNSA
   definition rather than only the scope's.

### 6.3 P1 — Realism, inside Project 2's own scope

4. **LLM response generation behind the inference layer**, with the canonical architecture's
   missing pieces: Filter/Router (prompt injection, DoS, **Denial-of-Wallet**), System State
   Manager, Session History Curator. Task 4.3 already measured that a 3B model does not
   improve *ranking* at ~1000× latency, so the division of labour is: **granular reasoning
   decides, the LLM renders.** That is a publishable negative-plus-positive result.
5. Address the three unsolved simulation failures the SoK lists — `top`, `vim`, outbound
   network actions — at least for the commands the action catalogue actually needs.

### 6.4 P2 — The novelty

6. Learn the policy: bandit/RL over the existing action catalogue with **information gain as
   reward** — precisely the SoK's §V-D proposal.
7. Real-time next-step prediction to *steer* the attacker — the SoK's longer-term direction,
   and the thing Project 3's agent would make measurable.

### 6.5 P3 — Packaging (the 1k-stars path)

8. Open-source the harness as the configurable architecture the SoK says does not exist:
   LICENSE, `pyproject.toml`, CI, Docker Compose, SECURITY, CONTRIBUTING, CITATION.cff,
   README with the dashboard GIF, and the frozen labelled corpus released as a dataset.

**Defensible paper framing:** *the field optimised generation and neglected inference.*
This project supplies a calibrated, explainable, ATT&CK-grounded inference layer plus the
information-gain objective the SoKs call for, demonstrates on a controlled harness that LLM
generation does not improve classification — establishing where the LLM belongs and where it
does not — and exposes a frozen attacker protocol that lets a separately-trained offensive
agent close the loop.

### 6.6 Should Projects 2 and 3 be merged?

*(Revised: the owner asked to set timeline constraints aside, so the calendar argument is
withdrawn. The conclusion is unchanged but now rests on methodology alone.)*

**Recommendation: consolidate the packaging, not the projects.** One repository, one paper,
three cleanly separated layers — but two distinct contributions that stay distinct.

**The argument that replaces the timeline one.** With the calendar gone, the question becomes
whether a merged result would *mean* anything, and it would not, for a reason that has nothing
to do with time:

> A joint attacker–defender result is only interpretable if each half has been validated
> independently first.

If Project 3's agent attacks Project 2's honeypot and the honeypot "wins", you cannot tell
whether the deception is good or the attacker is weak. If the attacker wins, you cannot tell
whether the honeypot is bad or the agent is strong. Attribution requires **both** baselines:
the agent measured against a static target (Metasploitable 2 / DVWA, Project 3's own plan),
and the honeypot measured against a known-simple attacker — which is already done, and is
where the Cowrie 0% vs GNSR 60% and the static/stall/scripted controllers in
`closed_loop.json` come from.

That sequencing is **methodological, not calendrical**. It survives any amount of available
time. So merging does not remove work; it removes the boundaries that make the work legible.

**What merging would cost:**

1. **Contribution blur.** "Granular reasoning over uncertain attacker behaviour" and "a
   fine-tuned SLM pentest agent" are two contributions with two literatures and two sets of
   reviewers. A single paper claiming both reads as two thin papers.
2. **Rubric conflict.** Project 2 is the Granular Computing course project — Rough/Fuzzy Sets
   must stay at the centre. Project 3's centre is fine-tuning plus agent design. One artefact
   cannot put both at the centre.
3. **Risk concentration.** A monolith that lands at 80% demonstrates nothing. Two components
   that land at 80% still demonstrate two things.

**What is genuinely worth consolidating** — and this part of the instinct is right:

- **One repository** (monorepo): `gnsr/` defender, `redteam/` attacker, `protocol/`,
  `harness/`, shared CI and shared metric definitions. Better for the open-source goal — one
  README, one install, and one demo GIF of the co-evolution loop rather than two half-GIFs.
- **One paper or thesis chapter**, whose headline result is the joint one.
- **One shared protocol** (JSON over stdio, §6.1), so the loop is reproducible and the
  attacker stays a separate process.

**The joint experiment should be the capstone, not the foundation.** It answers a question
neither half can answer alone: *does the granular policy's advantage survive an adversary that
adapts?* Today's +2.40-turn result is against a **scripted** attacker. Against Project 3's
agent the answer could go either way — and a negative result is still publishable, because it
would say either that granular reasoning holds against scripted and LLM attackers alike, or
that it does not, and the field has no measurement of either.

---

## 7. The Project 2 / Project 3 boundary, stated precisely

The owner's framing is right: **Project 2 is the defender and owns its own SLM for reasoning
and deception; Project 3 is the attacker with an adversarial mindset; they stay separate and
are put against each other at the end.** Two refinements and one warning.

### 7.1 "They can't work together" is true at the code and model level, false at the experiment level

They must never share a model, never import each other's code, and never share state. They
must share **exactly one wire**: the attacker protocol. That is not a compromise — it is what
makes the final matchup reproducible, and it is the only reason the joint result can be
attributed to the systems rather than to a coupling nobody can see.

### 7.2 The two SLMs are different models, and that is a decision

| | Project 2's SLM | Project 3's SLM |
|---|---|---|
| Input | attacker command + session context | scan / recon output |
| Output | candidate TTPs + confidence; deception rendering | next action + tool call |
| Trained on | ATT&CK procedures, the frozen labelled corpus | SecKnowledge 2.0, sanitised HTB / VulnHub walkthroughs |
| Objective | interpret and deceive | plan and exploit |
| Mindset | defensive | offensive |

These are different tasks with different data and different objectives. Using one model for
both would collapse both contributions into one, and would also be technically wrong — the
defensive model needs calibration over a taxonomy, the offensive one needs tool-call planning.

### 7.3 Warning: the first joint run measures fidelity, not reasoning

Project 3's attacker targets **real** vulnerabilities — SMB, web CVEs, Metasploit modules.
Project 2's `VirtualHost` answers a small allowlist and returns `command not found` for most
of it. An LLM attacker will conclude it is fake within a few turns.

So the first joint result will mostly be a measurement of **simulation fidelity**. That is
itself a legitimate finding — it is precisely the SoK's documented failure mode (compound
commands, dynamic output, outbound network actions) — but it is **not** the reasoning result.
Ordering therefore matters: Project 2's P1 fidelity work comes **before** the joint run, not
after it.

### 7.4 Asymmetric value: the honeypot is a supplementary target for Project 3

Project 2's honeypot has no exploitable vulnerabilities, so Project 3's CVE-coverage metric is
meaningless against it. Project 3's core evaluation stays on Metasploitable 2 / DVWA; the
honeypot is a *second, adaptive* target that strengthens the claim without replacing its own.
In the other direction, Project 3 is Project 2's **primary** target adversary. That asymmetry
is fine and worth stating explicitly rather than discovering.

### 7.5 Timing: the protocol is early, the first joint run is early, the final result is last

The protocol is cheap and belongs early. The first *rough* joint run should happen as soon as
Project 3 has anything runnable — not at the very end — because the likely outcome is that
Project 2's surface needs changes, and finding that late is expensive.

---

## 8. References

1. R. A. Bridges, T. R. Mitchell, M. Muñoz, T. Henriksson. *SoK: Honeypots & LLMs, More Than the Sum of Their Parts?* arXiv:2510.25939, Oct 2025.
2. S. Nyamwaya, S. Khorsandroo, M. Abdelsalam, E. Bertino. *Intelligent interactive honeypots: A systematization of AI-driven cyber deception.* Computer Science Review 63(A), 2026. Artifacts: `github.com/voste22/SoK-IIH-Artifacts`.
3. M. Vero, F. Kaczmarczyck, I. Petrov, I. Shumailov, J. Hayes, N. Heinen, T. Fan, L. Invernizzi, M. Vechev. *Honeyval: A Comprehensive Evaluation Framework for LLM-powered HTTP Honeypots.* arXiv:2605.29963, May 2026.
4. T. N. Nunez Migliorisi. *Empirical Telemetry-Based Metrics for Evaluating Honeypot Realism and Deception Effectiveness.* IJNSA 18(1), Jan 2026. DOI 10.5121/ijnsa.2026.18101.
5. P. Malhotra. *LLMHoney: A Real-Time SSH Honeypot with LLM-Driven Dynamic Response Generation.* arXiv:2509.01463, Sep 2025.
6. *LLMHoney-RT: A Real-Time Adaptive SSH Honeypot with Efficient LLM Response.* Springer, 2026. DOI 10.1007/978-3-032-23260-1_18.
7. *GenPot: A Generative Honeypot Architecture for Adaptive Web and API Honeypots.* Applied Intelligence, 2026. DOI 10.1007/s10489-026-07442-4. Code: `github.com/antoniol00/GenPot`.
8. *Cloud-Deployed Adaptive SSH Honeypot with Reinforcement Learning.* IEEE, 2026.
9. *Reinforcement Learning-Driven Honeypots: Tactic-Based Defense for Industrial Control Systems.* 2026.
10. *HoneyIoT: Adaptive High-Interaction Honeypot for IoT Devices Through Reinforcement Learning.* arXiv:2305.06430.
11. V. S. C. Putrevu, A. Sood, S. Chattopadhyay. *ADAPT: Adaptive Camouflage Based Deception Orchestration for Trapping Advanced Persistent Threats.* ACM DTRAP 5(3), 2024.
12. R. Gabrys, M. Jasiński, P. Rosiński. *HoneyGAN pots: A deep learning approach for generating honeypots.* arXiv:2407.07292, 2024.
13. T. Yu, J. Zhang, Y. Li. *HoneyFactory: Container-based comprehensive cyber deception honeynet architecture.* Electronics 13(2), 2024.
14. Z. Aradi, S. Bottyán, E. Kail, E. Rigó, A. Bánáti. *Metrics-driven evaluation and optimization of honeypots.* Acta Polytechnica Hungarica 22(12), 2025.
15. S. B. Weber, M. Feger, M. Pilgermann. *Don't stop believin': A unified evaluation approach for LLM honeypots.* IEEE Access, 2024.
16. Boffa et al. *LogPrécis* — LLM-based ATT&CK labelling of honeypot logs.
17. NIST SP 800-160 Vol. 2 — *Developing Cyber-Resilient Systems.* Dec 2021.
18. Tools: **Checkpot** (`honeynet/checkpot`), **T-Pot** (`telekom-security/tpotce`).
19. Adjacent neuro-symbolic work, not honeypot-specific: *NeuroGraph* arXiv:2609.00604 (2026); *Automating Attack Graph Construction for Agentic Pentesting* arXiv:2609.15523 (2026).
