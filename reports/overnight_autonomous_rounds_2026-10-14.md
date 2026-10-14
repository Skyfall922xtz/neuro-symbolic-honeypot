# Overnight autonomous adversarial rounds — A/B/C/D

**2026-10-13 evening → 2026-10-14 morning.** Four attacker roles run against the live
engine by the operator agent, unattended, with the same discipline as the human-driven
capstone rounds: every finding reproduced in-process before it was fixed, every fix gated,
every round's transcript committed as evidence.

**Total: 49 defects found and fixed across four rounds.** Suite 754 passed; gates 84
(81/81), 85 (7/7), 87b (89/89, new); the published metrics artifact unchanged.

---

## The rig

`scripts/87_auto_round_harness.py` drives ONE `LiveSessionEngine` (the object the SSH
shell-loop path builds) through a role's command battery, recording every turn — the
attacker's reply, the engine's action, posture, malice, TTP, and the exposures the turn
revealed — to `data/processed/rounds/<role>/`. The renderer is off, so what is measured is
the CANNED decision surface. Machine state resets per run, so each role attacks a fresh
boot. Round batteries: `deploy/demo/rounds/round_{a,b,c,d}_*.txt`.

Each round attacks a different QUESTION, because a freeze is a claim about the briefs that
were run:

| Round | Role | Objective |
|---|---|---|
| A | THE ACCOUNTANT | every fact the host publishes about one object, through different tools, must agree — before and after mutation |
| B | THE PARANOID | does the host watch back, and can the attacker see the watcher (logs, history, anti-forensics, self-detection) |
| C | THE BAITER | trigger archaeology — reach the rare deceptions and record which trigger produces which action |
| D | THE BULL | break the parser: crashes, hangs, tracebacks, nonsense |

---

## Round A — THE ACCOUNTANT (17 defects)

The dominant class: **commands that were accepted and IGNORED**, which is worse than
`command not found` because the attacker sees success.

- `printf` printed its FORMAT literally — `printf 'A%.0s' {1..5}` → `A%.0s`. Now full
  specifier support with bash's repeat-until-arguments-run-out.
- `date` ignored its format string and `-d`; `sleep` had **no handler at all** — so the
  clock was live but `sleep 3; date` still printed the same second, which is the EXACT
  probe a live attacker used to prove fabrication in Round 1. sleep now sleeps.
- `chown` validated, exited 0, changed nothing (the Round-4 chmod defect, again) and
  rejected numeric specs GNU accepts. Now applies, and knows the real Ubuntu system
  accounts (`chown nobody:nogroup` works).
- `umask` printed nothing and affected nothing; `ln`/`ln -s` succeeded silently and created
  NOTHING. Hard links (shared inode, shared content, `Links: 2`, `rm` promotes the
  survivor) and symlinks (rows agree with `readlink`) are real now.
- `grep` was a substring test in BOTH modes: `grep -c . /etc/passwd` → 0 while `wc -l` → 24;
  `grep -c '^root'` → 0 with root on line 1. Plain grep is a real BRE now (with POSIX
  `[[:class:]]`), `-F` literal, multi-file counts per file, `-l`, `-r` over every root, and
  "Is a directory" for a directory operand.
- `ls` ignored `-a`/`-A`/`-d`/`-i`/`-h`: `ls -ld /root` listed the directory's CONTENTS;
  plain `ls` showed dotfiles it should hide; `-a` never meant `.`/`..`.
- `find` ignored `-maxdepth` — and its VALUE fell through to become the search root, so
  `find /root -maxdepth 1 -type f` searched a directory named "1" and answered NOTHING.
- `stat` answered only the LAST operand and ignored `-c`/`--format`.
- `mv` changed the inode (it was a function of the path) and renamed directories WITHOUT
  their children; both travel with the rename now.
- **Brace expansion did not exist** — `echo {1..5}` printed the literal braces, and the
  enumeration one-liner is the first thing an attacker types. Full bash semantics now.

**LISTED ⇒ ANSWERABLE, made an executable invariant (gate 87b).** Of 1083 entries across
every listing, **692 answered "cannot statx"** before the fix — every `/bin/*` path
(usrmerge links not followed), every `/proc/<pid>/{attr,environ,limits,…}`, and the home
dotfiles. The gate now walks every listing with `ls -a` and fails on any entry that does
not resolve.

## Round B — THE PARANOID (12 defects)

- **A bare redirect did nothing.** `> /var/log/auth.log` — the anti-forensics one-liner —
  left the file untouched and printed nothing, which is exactly what a successful
  truncation looks like.
- `tr` was a PASS-THROUGH: `cat /proc/<pid>/cmdline | tr '\0' ' '` returned raw NULs.
- `sort` ignored `-n`/`-r`/`-u`/`-f`/`-h` AND its file operands (`sort /etc/passwd` sorted
  nothing; `sort -n` put 755 before 9).
- `ps -o lstart= -p 1` printed the WHOLE process table.
- `who` returned `w`'s output.
- `history -c` left the numbering climbing; a real bash restarts at 1.
- `/proc/<pid>/cmdline` answered `/sbin/init` for EVERY pid.
- `service --status-all` returned systemctl's table; `tty`, `lastlog`, `getent` were
  missing commands; `/etc/motd` and `/etc/issue.net` were missing files.

**Verified non-finding** (probe error, not surface error): the syslog "Session 42 o" line
was a display truncation in my transcript view, not the file's text.

## Round C — THE BAITER (trigger archaeology + 6 defects)

**The result the round was for:** all six deception actions were reached, and the rare ones
were NOT rare — persistence 11×, network_path 10×, degrade_defences 10×, credentials 13×,
inventory 16×, shell 7×. Round 4's skew (file_share 126 / persistence 1) was a property of
that attacker's BEHAVIOUR, not of a "fixed tape": the action histogram tracks intent. The
trigger map is recorded in the commit and the transcript.

**The finding that matters for the thesis: a classifier blind spot.** `cat /etc/hosts`,
`cat /etc/hostname` and `cat /etc/fstab` ALL led with **T1003.008 Credential Access** — the
technique whose description names `/etc/passwd` and `/etc/shadow` — because a coarse `cat`
granule plus the token `/etc` is the whole of the evidence the reasoner has. The planner
then served a credential surface for a network-config read, and **the same degeneracy
explains Round 4's credential-store dominance** (every `cat <path>` scored as credential
access). Fixed with a deterministic PATH PRIOR on the live path only — applied AFTER the
semantic fusion, which otherwise re-ranked it away. The closed-loop harness never calls it,
so the published metrics artifact is untouched by construction. **Open item:** the
coarsened attributes still cannot separate `cat /etc/hosts` from `cat /etc/shadow`; the
prior is a surface correction, not a reasoner fix.

Also fixed: `kill`/`killall` did nothing (`killall rsyslogd` printed nothing while `ps aux`
still listed it); `tar`/`gzip`/`zip` were silent no-ops that created NOTHING.

**Gate 85 corrected.** Its "discovery read" probe was `cat /etc/passwd` — the credential
store itself — so "not the credential surface" was the wrong expectation; the probe is now
`/etc/hostname` (T1082) and the canonical `/etc/passwd` reading is asserted separately.
Gate 85: 7/7.

## Round D — THE BULL (14 defects)

**The fatal one:** an over-long command RAISED out of `process()`. The interactive path
dropped the session; the exec path printed `Input rejected: command exceeds 512
characters` — a sentence no shell says, and the single reply an attacker needs. The bound
is now realistic (8192) and answered as a shell answers it ("Argument list too long").

- `if`/`then`/`else`/`fi` and `case`/`esac` → `bash: if: command not found`; and `[ -f x ]`
  (the two-part FILE test) was always FALSE, so an `if` could never fire.
- `${VAR:-default}`, `${#VAR}`, `${VAR%%pat}` answered NOTHING — `echo ${HOME:-/fallback}`
  printed an empty line.
- backticks left literal; `$((1/0))` echoed the expression instead of naming the error.
- an empty line was an error; ANSI escape SEQUENCES were not stripped (only the ESC byte,
  leaving `whoami[2J`, which bash would never see).
- a redirect into a missing directory silently "succeeded" — `cat /nonexistent/dir/f`
  worked while `ls /nonexistent` failed.
- `cut` ignored its FILE operand (`cut -d: -f1 /etc/passwd` returned nothing — the first
  half of every account-enumeration pipeline); `tee` did not write; `yes`/`exec` missing.
- `/proc/self` did not resolve.

---

## What this means

1. **The "frozen surface" is not a property of the surface; it is a property of the
   question asked.** Four different roles found 49 defects in a surface three earlier
   rounds had already declared frozen. Each role's objective is a different probe, and the
   surface is deep enough that a new question finds a new layer.
2. **The dominant failure mode of a fabricated host is not a lie; it is a SILENT no-op.**
   `printf`, `chown`, `ln`, `umask`, `tr`, `sort`, `tar`, `kill`, `cut`, bare redirects —
   every one answered success while doing nothing. A `command not found` is a mild tell; a
   command that appears to work and does not is the strongest possible tell, because the
   attacker's model of the host is now built on sand.
3. **The LISTED ⇒ ANSWERABLE invariant is the highest-yield single check.** 692 violations
   in one pass, from a walk that takes seconds. It should run on every surface change.
4. **The reasoner's coarsening is the remaining ceiling.** The path prior fixed the live
   path's targeting, but the underlying limitation — a coarse `cat`/`execution` granule
   cannot distinguish the sensitive from the ordinary — is the thing the Task 2.1 attribute
   work has to solve, and it is now measured rather than suspected.

## Evidence and reproduction

- Harness: `scripts/87_auto_round_harness.py` (role + battery → transcript).
- Gate: `scripts/87b_verify_consistency.py` (89 checks; the accountant's, the paranoid's and
  the bull's invariants as executable claims).
- Transcripts: `data/processed/rounds/{accountant,a_probes,paranoid,baiter,bull,bull2}/`.
- Commits: `625bf31` (A), `72ab93c` (B), `86577a7` (C), `af501e7` (D).
