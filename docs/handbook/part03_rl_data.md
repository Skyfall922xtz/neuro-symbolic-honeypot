## Chapter 4 — Reinforcement learning, briefly — and why this project hardly uses it

### The shape of the problem

Reinforcement learning is the branch concerned with an **agent** acting inside an
**environment**, receiving **rewards**, and trying to maximise the total. Formally: find a
**policy** — a mapping from observed state to action — that maximises expected cumulative
reward. The vocabulary maps onto things you know:

| RL term | systems translation |
|---|---|
| policy | a scheduler's dispatch policy |
| state | what a load balancer knows about its backends |
| action | the routing decision |
| reward | the feedback signal (latency? throughput?), delayed and noisy |
| value function | the expected return of a state — like a cost model, but learned |
| exploration vs exploitation | cache probing vs. serving the known-hot path |

The two ideas that make it work:

- **Trial, error, credit assignment.** The agent tries things; outcomes that followed good
  rewards get reinforced. The credit-assignment problem — which of the last fifty decisions
  earned the reward? — is the hard part, and the reason RL algorithms exist as a zoo.
- **Learning a value model.** Instead of only rewarding the immediate action, learn a
  function that predicts future reward from any state, so the agent can plan through it.

Policy-gradient methods (the family behind RLHF for chat models) work by nudging parameters
in the direction of actions that led to good outcomes — statistically hill-climbing on
expected reward. Value methods (Q-learning and its relatives) estimate the value of each
action in each state and pick greedily.

### Where reinforcement learning appears in this project's neighbourhood

The 2026 honeypot literature uses RL heavily: HoneyIoT learns its interaction policy as a
Markov decision process; a 2026 ICS honeypot uses Q-learning with a tactic-based reward; an
adaptive SSH honeypot learns a cloud-side Q-table; ADAPT orchestrates camouflage against
named APT groups. Honeypot interactions are a natural fit — there is a genuine adversary, a
genuine feedback signal (does the attacker keep going?), and no supervisor to imitate.

### This project's decision: a planner, not a policy

The project's response logic is **not** learned. It is a deterministic planner
(`PolicyPlanner`) that scores a small catalogue of deception actions against a *symbolic*
belief state, with information gain as the objective (Chapter 10). The choice is deliberate
and the trade is honest:

- a learned policy is better **at scale** — it can represent preferences nobody thought to
  encode — but it must be *trained inside the honeypot*, i.e. its reward signal is produced
  by the very attackers it is judging, and every behaviour change is a surprise you must
  rediscover;
- a deterministic planner is **verifiable and cheap** (≈75 ms per command, no GPU, no
  training loop, byte-identical behaviour on replay), and every decision it makes can be
  re-derived and inspected. For a research artefact whose claims must survive audit, that
  matters more than peak adaptivity.

The field's own systematisation (Bridges et al., 2025) proposes information gain as a
**formal objective function for RL-based honeypots** — this project implements exactly that
objective, deterministically, and leaves learning the policy as recorded future work. Said
plainly in the roadmap: *the SoK proposes as future work what this repository already
implements.*

### RLHF in one paragraph, since it explains the models you will meet

When you read that a chat model was "tuned to be helpful," the mechanism is RLHF: human
preference comparisons train a *reward model* for good answers, and a policy-gradient pass
tunes the language model toward it. One visible residue matters here: safety tuning makes some
models *refuse* requests that look adversarial. The project's first renderer choice
(`llama3.2`) refused benign render tasks whenever the prompt mentioned deception or
attackers — its policy-gradient-tuned safety layer fired on the vocabulary, not the content.
The replacement (an abliterated Qwen, with the safety mapping removed) renders the same
tasks 5/5. **The behaviour of a "small" model is substantially a property of its tuning,
not only its size.**

## Chapter 5 — Labels, splits, and the frozen dataset

### Where the ground truth comes from

A classifier needs a table of (observation → technique) pairs. The project's source is
**Atomic Red Team**: a library of small adversary-emulation tests, each mapped to ATT&CK
techniques. Parsing it produced **1,878 command-level records covering 344 techniques** —
and all 344 exist in the knowledge graph, so nothing references an unknown technique.

Each record is described by nine *condition attributes* — deliberately coarse features of
the command's shape, not its text: which binary family it invokes, whether it has network or
pipe characters, argument count, length bucket, executor, platform, elevation requirements.
These nine attributes are the sensory organs of the granular layer; Chapter 9 is entirely
about what they can and cannot see.

### The frozen split, and why "no atomic leaks across the split"

The dataset was split **stratified at the test level, seed 42: 1,462 train / 416 test**.
Stratified means each technique appears in both sides; frozen means the split is a committed
artifact, not a function call — so every later number is computed against the same rows. If
the split were regenerated per experiment, every reported metric would drift with it, and
headline comparisons across months of work would be meaningless.

Two data-provenance war stories from this phase are worth retelling because both are systems
problems wearing ML costumes:

- **Windows Defender quarantined Atomic payload files, deleting them from the clone.** The
  dataset was enumerated with `git ls-files` (what the commit actually records) rather than a
  filesystem walk (what happens to be on disk right now) — the difference between the
  manifest and the cache. Missing files were recovered from the pinned upstream SHA.
- **The ATT&CK release is pinned** (v19.2, sha256 recorded) and every id is checked against
  it. ATT&CK v19 *renames* are load-bearing in this project's numbers: revoked `T1562`
  "Impair Defenses" became `T1685/6/7`; a query about disabling antivirus must return the
  new id, not the old one. A silent re-fetch of "latest" would have changed every retrieval
  number without touching a line of code.

### What "frozen" buys, and what it costs

Because the split, the KG, and the embedding index are all pinned derived artifacts, the
project's evaluation loop can be replayed byte-for-byte — the closed-loop harness's digest
(`82892b7e9c6728f1`) is asserted in a gate precisely so that any accidental change to the
default path fails loudly. The cost is regeneration discipline: change the classifier and
you must regenerate and re-gate the artifacts, never edit them by hand.

That is the whole contract of Part I: **neural components as frozen, measurable, replaceable
parts; labels and splits as pinned evidence; gradient descent confined to model vendors.**
Everything the honeypot *does* at runtime is built in Part II.
