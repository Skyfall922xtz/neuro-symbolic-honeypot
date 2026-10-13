## Chapter 10.5 — The session belief, and the thing a single command can never tell you

Two modules carry the honeypot's memory, and they exist because of a criticism the project's
owner made of its own first build: *"are you trying to infer intent from one command? how is
someone going to infer based on one command?"* — correct on both counts. The per-command
reading is real but noisy; the session is where intent lives.

### The temporal belief: decay, not a window

`temporal.py` keeps a per-technique posterior over the session, weighted by **two decay
channels**:

```
step decay:  w = step_decay ^ (age in commands)      (default 0.72)
time decay:  w = time_decay ^ (gap_seconds / tau)    (default 0.5 / 300 s)
```

Decay rather than a sliding window because a window discards evidence abruptly — a command
that mattered can vanish at a boundary — while decay degrades gracefully on short sessions.
The phase tracker over a trailing window reports phase age and transition count, so the
operator can see *when* the session changed character.

The measured result is **mixed, and it is recorded as mixed**, which is the only honest
option: on a scripted recon→credential→lateral session the estimator no longer freezes, it
moves `discovery → execution` and detects 3 phase transitions — but the session estimate
matches the phase label on only **23% of commands** against the per-command reading's 62%.
Aggregation made intent *stable, not more correct*, and the reason is the bottleneck
identified in Chapter 9: the per-command membership vector is flat (~25 near-equal
candidates), so no weighting recovers information the classifier never produced.

The design decision that followed — **the per-command reading remains the operative intent;
the session estimate is reported alongside it** — is the shape of every good systems
decision: ship the component that works, report the component that is honest, and do not let
the elegant mechanism quietly become the default because it was newer.

### The disposition: posture a session earns

`disposition.py` answers a different question from the temporal estimator — not "which
tactic" but **"is this session hostile"** — and its properties are all deliberate:

| property | value | why |
|---|---|---|
| weighting | **cumulative** | a fact does not un-happen; a window would let an attacker wash their record with benign commands |
| aggregation | **worst thing seen, never an average** | an average is the wrong instrument for a decision that has to be right once. Thirty `ls` commands after a credential read leave it `malicious` |
| confidence | `floor + (0.98 − floor) × min(1, turns/10)` | monotone by construction — an earlier formula let confidence *drop* as the label hardened |
| bands | `benign` / `suspicious` / `malicious` | three states map to operator actions |

The rule the module lives or dies on: **reads are not writes.** `crontab -l` is
reconnaissance; `crontab -e` is persistence. `sudo -l` enumerates; `su -` escalates.
`systemctl status` reads; `systemctl enable` writes. The first implementation's regex
swallowed `-l` and labelled every listing a persistence write — which would have made a
curious admin indistinguishable from an intruder, and would have been *the* most dangerous
kind of bug in this codebase: not a crash, a wrong operator alert that looks right. (A
related small trap: patterns matched against a lowercased string must be compiled
case-insensitively, or `curl -T` scores as a download instead of the exfiltration it is.)

### Why these two modules never appear in the offline numbers

The closed-loop harness (which produces every published dwell/intelligence figure) never
imports the live engine, so its numbers are per-command and scripted-attacker-only. That is
stated plainly wherever those numbers appear: **the +2.40-turn dwell advantage is against a
script-follower.** Against a session-aware adversary the advantage could shrink, and the
honest measurement of that is the joint attacker/defender run, not a bigger version of the
same loop.
