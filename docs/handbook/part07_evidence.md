# Part III — Evidence: how this project measures itself

## Chapter 12 — The discipline: gates, controls, and known-answer inputs

### A gate is an executable claim

Every task in this project ends not with a paragraph but with a **gate script** — a
verification program whose exit code is part of the repo's definition of done (13 gates at
the latest count, suite of 754 tests). A gate is stronger than a test suite because it
asserts *properties of the claim*, including the properties that are easy to fake:

- **A gate iterates the artifact, not a sample.** `LISTED ⇒ ANSWERABLE` is checked by
  iterating every entry of `ls /usr/bin`. A sampled check would pin the happy path.
- **A gate carries controls in both directions.** The fingerprinting suite must report a
  hand-written plausible host as clean (else it fires on everything) *and* still catch the
  known-bad pre-fix surface (else it sees nothing). An instrument that can only report bad
  news is not a measurement.
- **A gate asserts the committed artifact.** When a fix could move a published number, the
  freshly built artifact is compared byte-for-byte against the committed one; any drift is a
  failure, not a diff to eyeball.
- **A gate derives its battery from its probe set.** Any list that must stay in step with a
  growing set is generated from the set — the live battery silently fell behind twice before
  this rule existed.
- **A gate's exit codes separate fatal from recorded weakness.** The fidelity-judge gate
  reports the default 3B judge as unfit (a FAIL line) *without* setting the failure exit
  code, because failing CI over an honest weakness pressures someone to weaken the floor.

### The instrument-first principle

> **Rule — measure the instrument on known-answer inputs before trusting what it says.**

The project's proof of this principle is Task 5.5 (Chapter 11): a fidelity judge scored six
replies no real host can produce — a tripled `whoami`, a success message for `true` — as
`plausible: true` for all six, one of them *naming its own defect in the `why` field while
ruling plausible*. The instrument was constant, not noisy; the earlier "fidelity effect is
below resolution, collect ~15× more data" reading was measuring the instrument's silence.

The same principle appears as: *when a good instrument disagrees with a label, suspect the
label's provenance first* — strong judges flagged captured "plausible" replies as
incomplete, correctly, because the *harness* was truncating `ps aux` at 1,200 characters.
The judge was right; the input was broken.

### Reproducibility as a contract

The pinned release, the frozen split (seed 42), the byte-identical closed-loop digest, the
seeded bootstrap intervals (1,000 resamples, so committed evidence does not drift), and the
gated artifacts together mean: any number in this book can be re-derived on a clean machine
from the repo, or the gates fail. That is the difference between a research artefact and a
demo.

## Chapter 13 — The live red-team record: four rounds, five attacker objectives

The strongest evidence in this project was produced by pointing a real adversarial agent at
the running honeypot over real SSH, from a ParrotOS guest on an isolated lab network, and
*believing its findings less than the engine's own log.*

### The measurement that made the rest possible

The server has two paths. `ssh host 'cmd'` takes an EXEC path: a fresh engine per
connection, exactly one turn, then discarded. An interactive shell takes the loop path: one
engine, N turns, state accumulating. Everything adaptive — session posture, belief, renderer
budget, deny-then-lure — exists only in the second. A real engagement measured **83 of 83
sessions as exec-path, `turns=1`**, posture stuck at `benign`, the adaptive layer never
running. A per-command client *cannot observe session-level deception*; a run that uses one
measures the per-command surface while believing it measured the contribution. Every brief
since holds one session (`session_driver.py`, a pty inside one process), and every brief
forbids the exec path.

### What the rounds found

| round | attacker objective | headline finding | disposition |
|---|---|---|---|
| 1 | objective-driven recon | **16 findings, 5 critical** against the "frozen" surface | 8 fixed (shared inode 262146 across every file; a frozen clock; `date --version` printing the date; `id`/`su`/`passwd` giving three answers about one account; `ss` vs `/proc/net/tcp`; `ps` vs `/proc`; `/etc` ownership); 1 rejected with evidence (a "wrong" debian_version that is correct for Ubuntu 22.04) |
| 2 | temporal consistency | clock reset per-session on reconnect; `md5sum` hashed the *path* not the content; redirect parsing; log append order | fixed; and the "unreproducible" three proved real when the probe shape was corrected |
| 3 | insider stressing the write path | write-path coherence | fed Round 4's targeting |
| 4 | write/metadata machinery | `stat` fabricating files that don't exist; `chmod` validated, exited 0, changed nothing; missing `rmdir`/`for`/`sudo`/`grep -E`; one canned page per URL with a frozen `Date:` header | all fixed; gate 84 → 81/81 |

### The dormancy verdict, and its disproof

Round 4's report concluded the adaptive layer "plays a fixed tape," on the strength of an
A/B test: `cat /etc/passwd` byte-identical before and after a credential dump. The
dashboard's event log for the same session: **decisions on 205 of 205 turns**, posture
`benign → suspicious → malicious` (malice 0.108 → 0.375 → 0.967), **six distinct actions**
(expose_file_share 126, expose_shell 34, degrade_defences 20, expose_system_inventory 19,
offer_network_path 5, present_persistence_hook 1). The A/B result was real but tested the
wrong channel: the policy's observable effect is the surfaces it reveals, not the reply to
the command being asked. (Also: 92 of the attacker's 205 "commands" were driver sentinels.)

> **Rule — an attacker's report describes what the attacker could see; the engine's log
> describes what the engine did. A claim about the engine needs the engine's record.**

### The freeze that wasn't

Task 4.21 declared the surface frozen under a stopping rule ("two independent blind
attackers, no new critical/high findings"). The stopping rule was executed honestly — and it
was still wrong, because *a freeze is a claim about the briefs that were run, not about the
surface.* Objective-driven engagement found what tell-hunts could not. The surface was
repaired and re-frozen against the new attacker class; the residual list (timing ratio,
binary sizes, lean `/etc`, exit-status heuristic, `MAX_SESSIONS=2`) is published inside the
attacker briefs themselves.

### Round 5, and what it is designed to measure

The current brief (DOUBLE BLIND) hands the attacker the counter-surveillance objective the
four rounds never attacked: does the host react *to me*, and can I prove it. It asks for six
verbatim A/B battery rounds across the session, a lure ledger, a fabrication hunt of at
least 15 known-answer commands, a deliberate disconnect/reconnect persistence test — and the
C8 game: map the decoy's hidden playbook, prove two trigger→lure links, and drive the
session to the rarest deception (the persistence hook, 1-in-205 by accident) by *deliberately*
building an "established presence" pattern. Whatever the result, it is measured: an attacker
who cannot catch the reaction, having tried everything, has produced the strongest possible
evidence for the under-expression gap — and one who can, has produced the strongest possible
evidence against it.
