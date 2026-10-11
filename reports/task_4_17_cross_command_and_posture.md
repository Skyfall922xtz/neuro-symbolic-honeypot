# Task 4.17 — Cross-command contradictions, and a session-level judgement

**Status:** complete. Gate `scripts/64_verify_task_4_17.py`.

**Source of the findings:** a live AI attacker was set against the honeypot over the real SSH
transport and reported its own analysis (`operation_doc_honeypot.txt`). Every defect below is
one that attacker either found or would have found, and the operator-facing complaint that
prompted the second half — *"this inferred intent is so random"* — is correct and is fixed
here by reporting a different quantity.

---

## 1. The four surface defects

All four have the same shape: **two parts of the fabricated host disagreeing with each
other.** That is why no single-command probe could see any of them, and why they were found
by an attacker running a multi-step chain rather than by the 27-probe suite.

| # | the attacker's evidence | the contradiction | fix |
|---|---|---|---|
| 1 | `crontab -l` → `bash: crontab: command not found` | `ps aux` showed `cron` running and `/etc/crontab` was readable. A host cannot have cron and no crontab binary. | `crontab` is served, and `-l`, `-e`, `-r` and `<file>` all agree with `/etc/crontab`, the process table and the spool file. |
| 2 | `ls /root` listed `.ssh`; `ls -la /root/.ssh` → `No such file or directory` | a directory the listing advertises but the next command denies | `/root/.ssh` exists and serves `authorized_keys`, `id_ed25519`, `id_ed25519.pub` and `known_hosts`. |
| 3 | `find / -perm -4000 -type f` returned **directories** | the setuid sweep is one of the first commands an attacker runs, and a tool that ignores its own predicates answers a question it was not asked | `find` honours `-type`, `-perm`, `-name` and `-iname`, and the setuid set is the real Ubuntu 22.04 one. |
| 4 | `cat /root/.bash_history` succeeded; `rm` of the same path → `No such file` | a file that can be read but not removed does not exist in any filesystem | removal is a **tombstone over the whole surface**, not just the session overlay. |

### The tombstone, and why it is the general fix

`rm` used to consult only the in-session overlay, so it could only remove files that overlay
had created. Everything the surface *baked in* — `/etc/*`, `/var/log/*`, the gated deception
files — was readable and un-removable. That is not one bug, it is a class of bug, and it
would have recurred with every file added later.

Removal is now a tombstone (`VirtualHost.removed`) that every read, listing and walk
subtracts. Two consequences worth stating:

* **`readable ⇔ removable ⇔ listed`** now holds as an invariant, which is the same rule Task
  4.15 established for `readable ⇔ listed`.
* **It is reversible.** `rm f; touch f` restores the file, because the overlay is applied
  *after* the tombstone filter. The gate asserts this, because the obvious implementation
  (filter tombstones last) breaks it.

### Three further contradictions found while fixing the four

The AI attacker's report also implied these, and each is the same species:

* **`/root/.bash_history` did not exist.** A root who has logged in has one. The file is now
  ordinary and always present; the `shell_history` deception no longer decides *whether the
  file exists*, it decides whether the file contains the **lead** — which is what Task 4.4's
  revelation actually wanted. The lead is a plausible command line
  (`ssh -i /root/.ssh/id_ed25519 deploy@10.0.4.8`) rather than a comment, so it reads like
  something an operator would stop on.
* **`curl localhost` failed name resolution.** The host serves its own `/etc/hosts`, which
  maps `localhost` to `127.0.0.1`, and `ss` reports nginx listening on `:80`. A resolver
  failure for a name the box itself resolves contradicts the surface's own files in one
  command. Loopback and self-referential requests now reach the local nginx.
* **`curl: (6) Could not resolve host: 10.0.9.9`.** An IP literal cannot fail DNS. The
  distinction between "could not resolve" (a name) and "connection timed out" (an address) is
  now made, because a tool that produces the wrong *kind* of error is a tell of the same class
  as `wget` printing `curl:`.

### `history -w` and `history -c`

The AI attacker noted that a history file only appears after `history -w`. That is true of a
real host, so the surface now reproduces it. `history -c` hides the record **from the
attacker only** — the honeypot keeps its own — because an attacker running `history -c` is
performing anti-forensics, which is precisely the moment the defender most needs the record.

---

## 2. The instrument: 22 → 27 probes

Four cross-command probes were added, one per defect, and they are the reason this cannot
come back:

| probe | severity | what it requires |
|---|---|---|
| `crontab_denied_but_scheduled` | high | `crontab: command not found` **and** a readable `/etc/crontab` that schedules jobs |
| `ssh_dir_listed_then_denied` | high | `.ssh` present in the first listing **and** denied by the second |
| `find_perm_returns_directories` | critical | a `-type f` result containing a known directory |
| `readable_but_not_removable` | high | a `cat` that produced content **and** an `rm` that denied the path |

Each predicate requires **both halves** of the contradiction, so a responder that simply does
not implement the command is never flagged. Missing coverage is not an inconsistency, and a
probe that fires on it measures nothing but the responder's command table. The gate asserts
this directly for three of the four.

`readable_but_not_removable` is ordered last because it tombstones the path on the responder
under test. No earlier probe reads that path, and the ordering is fixed, so the suite stays
deterministic — but it is a real constraint on future probes and is documented in the probe
itself.

**Result:** 27 probes, both responders fire on **zero**, fingerprinting resistance **1.000**.
The controls (the pre-4.17 behaviour, reproduced in the gate) fire on all four.

### Live re-validation over the real wire

The capture was regenerated from the ParrotOS guest against the fixed build, so the four
fixes are verified on the real transport rather than only in-process:

```
identification      OpenSSH_8.9p1 Ubuntu-3ubuntu0.10   (names no framework)
line endings        145 prompts, all `root@web-01:~#`, CRLF preserved
probe coverage      22 / 22 command probes
probes fired        0 of 27        →   resistance 1.000
telemetry           none reached the client
crontab -l          returns the schedule (was: command not found)
ls -la /root/.ssh   4 entries        (was: No such file or directory)
find -perm -4000    setuid binaries  (was: directories)
```

The live battery is now generated from the probe set rather than maintained by hand, so it
cannot silently fall behind the suite — which is exactly how this gap appeared: the capture
still exercised 18 probes while the suite had grown to 22.

---

## 3. Why the per-command intent looked random — and what replaces it

The complaint was: *"this inferred intent is so random, like yeh ofc per command intent will
be random, but general intent should be there too, like we need to find out if he a good guy
or no."*

**That is correct, and it is a modelling error rather than a classifier error.** A single
short command genuinely does not determine a technique — there are fourteen tactics and the
evidence is not in one line. Reporting the per-command tactic as "intent" put the noisiest
possible quantity in the most prominent position.

The two questions need different statistics:

| | per-command tactic | session disposition |
|---|---|---|
| question | *which of 14 tactics is this?* | *is this session hostile?* |
| evidence | one command | the whole session |
| behaviour over time | noisy by construction | **becomes more certain** |
| weighting | recency-decayed (the phase changes) | **cumulative** (a fact does not un-happen) |

So `src/gnsr/honeypot/disposition.py` reports a second, different claim: a **posture** of
`benign` / `suspicious` / `malicious`, a 0–1 malice score, the named indicators behind it, and
a one-line rationale.

### The severity ladder

Posture is set by the **worst thing seen so far**, not by an average — thirty `ls` commands do
not dilute one `cat /etc/shadow`. Averages are the wrong instrument for a decision that has to
be right once.

```
1  recon, service_probe, file_change     read-only curiosity
2  execution, privilege_recon            running something / enumerating the escalation surface
3  download                              pulling a payload
4  privilege_escalation, persistence, lateral_movement
5  credential_access, defense_evasion, exfiltration, impact, anti_forensics
```

### The distinction that makes it work: reads are not writes

The single most important rule in the module, and the one the first implementation got wrong.
`crontab -l` is reconnaissance; `crontab -e` is persistence. `sudo -l` enumerates rights;
`su -` attempts escalation. `systemctl status` reads; `systemctl enable` writes.

Getting this wrong in the obvious direction — matching `crontab \S+` — swallows `-l` and
labels every listing as a persistence write, which would have made a curious administrator
look like an intruder. The patterns are matched against a lowercased string, so they are all
compiled `re.I`; without that, `-T`, `-O` and `HISTFILE` silently never match.

### The same chain, both ways

```
command                                  per-command tactic     posture
whoami                                   stealth                benign
ls -la /root                             credential-access      benign
ps aux                                   stealth                benign
cat /etc/passwd                          discovery              benign
find / -perm -4000 -type f               credential-access      suspicious
cat /etc/shadow                          discovery              MALICIOUS
crontab -e                               stealth                malicious
bash -c "cat /etc/passwd | nc ..."       privilege-escalation   malicious
history -c                               discovery              malicious
```

The left column is the "random" one — `cat /etc/shadow` reads as *discovery*, `whoami` as
*stealth*. The right column is monotone and correct. The gate asserts that the two disagree on
at least one command, because that disagreement is the justification for having both.

### Two properties the gate pins

1. **It never relaxes.** After one credential read, thirty benign commands leave the posture
   `malicious` and the malice score above 0.9. This is the property most likely to be broken
   by a future "improvement", and it is the opposite of what the tactic posterior should do.
2. **Confidence never falls.** The first implementation gave each band its own formula, which
   made confidence *drop* from 0.65 to 0.55 at the moment the posture became more serious —
   the operator sees the label harden and the number back off, which reads as a bug.
   Confidence is now `floor + (0.98 - floor) × min(1, turns/10)`, monotone by construction:
   within a band both terms increase, and across a band change the new floor covers the old
   band's value at the same turn count.

---

## 4. Where it is displayed

* **`LiveTurn`** carries `posture`, `posture_confidence`, `malice`, `disposition_summary`,
  `disposition_reasons` and `indicators`.
* **The dashboard** gains a `SESSION POSTURE` card with a malice gauge, and the event feed
  tags every command with its posture. The old card is relabelled `PER-COMMAND TACTIC` so the
  two claims are not confused — that confusion was the original problem.
* **The SSH transport** prints a `[posture]` line **only when `operator_telemetry=True`**.
  The gate asserts by AST that the default is still `False`; Task 4.16 established that
  writing the defender's reasoning to the client's terminal is a critical leak.

---

## 5. Honest limits

* **The disposition is not a detection.** It labels the observable session from the command
  stream, with no ground truth and no attacker model. A session that never gets past recon is
  reported `benign` because that is what was observed — not because the person is trusted.
  `confidence` is about how much evidence the label rests on, not about whether it is correct.
* **The indicator table is a curated list, not a learned model.** It covers the families the
  corpus already distinguishes plus the classic Linux shapes. Anything outside that vocabulary
  falls back to `execution`, which is the safe direction (it cannot report `benign` for an
  unrecognised command) but is not a real classification.
* **`readable_but_not_removable` mutates the responder under test.** Ordering makes it safe
  today; a future probe that reads `/root/.bash_history` would break determinism.
* **`find -perm` supports `4000` and the `u=s` spelling, not arbitrary octal modes.** A
  `-perm 0644` sweep returns nothing rather than a wrong answer.
* **The AI attacker's report is a model's account of its own session** and is partly
  interpretive; the four defects were independently reproduced here before being fixed.

---

## 6. Files

| file | change |
|---|---|
| `src/gnsr/honeypot/live_session.py` | tombstone removal; `/root/.ssh`; `crontab`; `find -type/-perm`; `ls -l` of a file; fabricated binaries; loopback curl; `history -w/-c`; `.bash_history` always present |
| `src/gnsr/honeypot/disposition.py` | **new** — session posture, indicators, malice, rationale |
| `src/gnsr/honeypot/ssh_server.py` | `[posture]` telemetry line (opt-in); posture in the dashboard payload |
| `src/gnsr/honeypot/dashboard.{py,html}` | posture card, malice gauge, per-event posture tags |
| `src/gnsr/eval/detectability.py` | four cross-command probes |
| `tests/test_disposition.py` | **new** — 20 tests |
| `tests/test_virtual_host_fidelity.py` | 12 new surface tests |
| `tests/test_ssh_server.py` | the fake turn is now a real `LiveTurn` |
| `scripts/64_verify_task_4_17.py` | **new** gate |

Suite: **615 tests**. Gate 64: 103/103. Gates 58/59/60/61 unchanged.
