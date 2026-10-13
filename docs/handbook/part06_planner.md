## Chapter 10 — The planner: what lie to tell, and when

### Two modes, one objective, one constraint

The planner (`PolicyPlanner.plan(verdict, session_features, *, observed=None)`) chooses one
of eight deception actions (or `stall`) each turn. Its logic is a formalisation of something
an interrogator knows: **what you do next depends on whether you already know what they
want.**

- **Explore** (verdict uncertain — a wide boundary): maximise **expected information gain**
  over the candidate distribution. The response is chosen to *reduce uncertainty*: serve the
  surface whose appearance will most sharply re-weight which techniques are still live.
- **Exploit** (verdict certain — a collapsed survivor set): maximise **engagement ×
  consistency** with the confirmed technique. Keep the attacker working the objective they
  committed to, with a surface that agrees with what they have already seen.
- **Coherence is a hard constraint, not a score.** An action is coherent when it serves the
  same ATT&CK tactic as the inferred intent. This constraint-earned-its-place: ranking all
  actions by raw information gain and hoping the top scorer was coherent produced the
  classic incoherent reply — `mimikatz` answered with a *file share*.

### The deny-then-lure sequence

The signature behaviour, observed live and in the closed loop:

```
$ cat /etc/shadow      →  Permission denied            (verdict uncertain: don't reveal yet)
$ secretsdump.py       →  credential-access surface appears
$ cat /etc/shadow      →  root:$6$demo$synthetic-hash...  (lure served: the session committed)
```

The decoy refuses the canonical credential command *until the session has demonstrated
credential intent*, then dangles crackable hashes. Measured against stock Cowrie (which
answers identically cold and warm because its answer is a pure function of the command
string), this is the adaptive-deception claim made concrete — and on a pure-Cowrie endpoint
with only the shell backend swapped for the project's engine, **adaptation went from 0% to
60%** on the same server, same files, same transport.

### Two defects in the objective, both found by measurement

**Defect 1 — engagement-only scoring.** The first exploit-mode scoring weighed engagement
alone. It collapsed to `stall` forever, because stalling is maximally engaging to a
scoreboard that never checks whether anything happened. Consistency weighting fixed it; a
planner whose default best action is *silence* is a planner that has quietly quit.

**Defect 2 — information gain outranking the goal.** In explore mode, the coarse categories
`file_ops` and `execution` (Chapter 9's attribute blind spots — `cat` anything looks the
same; `bash -c` anything looks the same) outranked the actual inferred goal: `cat
/etc/shadow`, correctly inferred as credential access, was answered with a *file share*
because a share was more informative about the coarse family. The fix, in both modes, is the
rule named in the roadmap: **a coarse observed family must defer to the inferred goal.** After
the fix, probing twelve adversarial phrasings (`bash -c 'cat /etc/shadow'`,
`python3 -c "open('/etc/shadow')…"`) produced **0 mis-serves**, and the divergence between
the adaptive host and a no-deception host over an attacker's own command list rose from
**4% to 9%** (against a structural ceiling of 46% — see below).

### The under-expression problem — this round's open question

The measurement that reframed the whole adaptive layer: on a real attacker's 92-command
session, the adaptive host's replies differed from a no-deception host's on only **4%** of
commands. The ceiling is **46%** — because a deception action can currently only *add a file
to a listing*; it never changes the reply to the command that elicited it. An attacker who
never reads the listing never sees the decision. The Round-4 report called this "the adaptive
layer is dormant"; the engine's log (decision on 205 of 205 turns, six distinct actions)
showed the policy was awake and the *expression* was asleep. **"The policy decided" and "the
attacker saw" are different claims; only the second can influence the attacker's belief.**

The selection half is fixed (above). The expression half — letting the decision change the
reply to the eliciting command — is a deception-design choice with a real fidelity cost, so
it is recorded as a tiered design rather than applied unilaterally. This is the honest
frontier of the project: **the planner's quality is no longer the limiting factor; the
channel it acts through is.**

> **Rule — a behaviour change belongs to the caller that motivated it.** The coarse-family
> fix above first fired on *every* call, including the offline closed-loop harness — which
> deliberately passes no observed family — and moved the project's published adaptive dwell
> from 5.565 to 4.723 turns, a 15% change to a headline number caused by a rule written for
> the live path. It was caught only because a gate compares the regenerated artifact against
> the **committed** one. The fix gates the rule on the argument that distinguishes the two
> callers (`observed is not None`), after which the artifact is byte-identical again.
> **Status: resolved.** This is why "verify unchanged" is done against the committed
> artifact, never against a remembered number.

## Chapter 11 — The response surface, and the model behind it

### The virtual host is a program, not a database

`VirtualHost` is a fabricated Ubuntu 22.04 host implemented as deterministic code: a command
table (~50 families), a virtual filesystem with an overlay (creations and deletions), a
live clock, a process table derived from `/proc`, listening sockets that agree with
`/proc/net/tcp`, log files that append in the right order, and a MOTD whose every number
matches the rest of the machine. No command ever executes: commands are *parsed as data*
and answered from the surface. The security posture is absolute — `ssh host 'rm -rf /'`
does string comparison and replies.

Three invariants were learned the hard way and are now enforced by gates:

> **LISTED ⇒ ANSWERABLE.** If `ls` advertises a file, `cat` must serve it. An advertised-but-
> unreadable file is a *hard* tell — two commands contradicting each other — whereas a lean
> `/etc` is a soft one. (This invariant later caused the *generative* renderer to ship on by
> default: the alternative to generating a plausible reply for an advertised-but-silent tool
> is silence, which is 100% wrong rather than ~15% wrong.)

> **readable ⇔ removable ⇔ listed.** `rm` must remove what `cat` could read — a tombstone
> every read, listing, and walk subtracts. Reversible: the overlay applies after the tombstone
> filter, so `rm f; touch f` restores `f`.

> **One source per fact.** `env`, `printenv`, `set`, and variable expansion all read one
> environment table; `dpkg -l` is generated from the same `/var/lib/dpkg/status` the files
> comes from; `ss` and `/proc/net/tcp` derive from one socket table. Two sources for one
> fact is a contradiction waiting for the attacker who compares them.

The surface's grammar grew under attack: a held session needs shell semantics — `$HOME`
expansion, `&&`/`||` as distinct from `;`, `$?`, redirect resolution against the working
directory, pipelines with per-stage line boundaries, quoted arguments, `$((…))` arithmetic
(hand-parsed, never `eval`), loops. Each of these was a real finding from a live round, and
each is now pinned by the 43-probe fingerprinting suite.

### The renderer: a language model behind the decision

The renderer exists to answer the fidelity question the canned surface cannot: what does the
host say for a command no table anticipated? Its architecture is the point of the project's
contribution to the field:

- The decision (action, tactic, technique) was already made, canonically, by the planner.
- The **Filter/Router** sits in front of the model like a WAF: it sanitises the attacker's
  text into the prompt (rewriting injection-shaped strings like "ignore previous
  instructions"), validates the reply (rejecting identity leaks, markdown fences,
  conversational refusals), enforces a wall-clock DoS budget per call, and enforces a
  per-session Denial-of-Wallet cap.
- The model is asked to *copy the canonical reply* — it phrases, it does not decide.
- Any failure — endpoint down, budget blown, rate limit, refusal — falls back to the canned
  reply. The additive layer can never make the host worse than the deterministic surface.

Three measured facts about the renderer are load-bearing:

1. **Coverage, not stealth, is the win.** Generative mode lifted advertised-binary coverage
   from 72.4% to 98.0% with zero unsafe failures.
2. **The measured null.** Behind a decision-preserving surface, canned vs rendered vs
   generative moved every published metric by less than a quarter turn — because the
   harness's adversaries (script-follower, deterministic reader, 3B LLM reader) react to
   reply *content*, and the renderer preserves content. The null is a property of the
   architecture, and it is a *bound* rather than an identity once the adversary is a
   language model.
3. **The fidelity channel needed calibration before it meant anything.** A 67-item known-
   answer benchmark (46 real replies, 21 deliberate fabrications) showed the default 3B
   judge had **sensitivity 0.10** — it missed 19 of 21 fabrications, and its balanced
   accuracy (0.54) sat *below* the majority-class floor: worse than answering "plausible"
   to everything. Two cloud judges cleared every floor (0.95/0.81 and 0.90/0.88), and a
   cloud judge's score is a *range* across runs, not a point. The fidelity comparison
   (canned vs rendered) is therefore formally unrun until it is re-run with a calibrated
   judge — a recorded decision, not an oversight.

> **Rule — one prompt gets one job.** An earlier harness asked one 3B model to choose the
> next command *and* judge the reply in a single call: generation consumed its attention and
> `plausible` came back near-constant. Generation and discrimination are different roles —
> separate prompts, separate calls, separate model knobs.
