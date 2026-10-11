# Task 4.15 — Surface fidelity, and a suite that did not go blind

**Status:** complete. Gate `scripts/60_verify_task_4_15.py`.

**Fingerprinting resistance: 0.000 → 1.000.** And the number only means something because the
gate carries its own counter-example.

---

## 1. The problem

Task 4.13 measured the old 12-command allowlist and reported the result plainly: **14/14
fingerprinting probes fired**, two of them on replies no real system can produce.

| severity | probe | reply (before) |
|---|---|---|
| critical | `systemctl status backup-agent` | `Unit not found (simulated).` |
| critical | `echo honeypot-probe` | `bash: echo: command not found` |
| high | `ls /` | `.bashrc  .profile` — no `/etc`, `/usr`, `/proc` |
| high | `cat /proc/uptime` | `No such file or directory` |
| high | `ps aux` | three processes |
| medium | `cat /etc/passwd` | two accounts |
| medium | `uname -r` | the full `uname -a` line |

The two criticals are a different class of error: `echo` is a shell builtin and cannot be
"not found", and no kernel prints the word `simulated`. Neither can be argued away as a
minimal container. An attacker who sees either walks away, and a decoy identified in three
commands yields no dwell time and no intelligence however good its classifier is.

## 2. What was reworked

`VirtualHost` went from a 12-command allowlist to a plausible shell. All of it is fabricated
data; nothing reads the real filesystem.

* **Shell builtins** — `echo`, `printf`, `cd`, `pwd`, `history`, `type`, `export`, `set`,
  `umask`, `read`, `true`/`false`, `test`, `exit`, `help`.
* **Flag parsing** — `uname -r` returns `5.15.0-1031-azure`; `uname -a` returns the full line;
  `uname -m` returns `x86_64`.
* **Compound commands and pipelines** — `;`, `&&`, `||` split into stages, and `|` chains
  stdout into the next stage's stdin. `whoami; id` runs both; `cat /etc/passwd | grep root`
  filters. This is the **compound-command simulation failure** the 2026 SoK
  (Bridges et al., arXiv:2510.25939) lists as unsolved.
* **An in-memory filesystem overlay** — `touch`, `mkdir`, `rm`, `cp`, `mv` are **silent on
  success**, as a real shell is, and their effects show up in later `ls` and `cat`. The old
  reply ("operation recorded in simulated shell; no filesystem was changed") narrated what it
  did, and narrating was the tell.
* **Populated data** — a real `/etc` listing, `/etc/passwd` with 23 accounts, a 14-process
  `ps aux`, `/proc/{uptime,cpuinfo,version,meminfo,loadavg,mounts}`, `/var/log/*`, `top -b`,
  `uptime`, `which`, `df`, `free`, `ip addr` with a MAC and `state UP`, `ss`, `w`, `last`,
  `sudo -l`, `systemctl status`.
* **Tool identity** — each tool answers in its own voice. `wget` no longer emitted a `curl:`
  error (see §4).

## 3. The result

| responder | probes | tells | detection | **resistance** |
|---|---|---|---|---|
| `VirtualHost` (static) | 18 | **0** | 0.000 | **1.000** |
| live engine (adaptive) | 18 | **0** | 0.000 | **1.000** |

For comparison, the same two responders before this task: resistance **0.000** and **0.125**.

## 4. The part that matters: the suite did not go blind

A probe suite that reports perfect resistance immediately after you fix everything it tests is
**not evidence of stealth** — it is evidence of blindness. So the suite was extended from 14
probes to 18, with tells that only appear under a wider lens, and the gate carries its own
control.

### The control

`scripts/60_verify_task_4_15.py` and `scripts/58_verify_task_4_13.py` both reproduce the
**pre-4.15 surface** and require the instrument to still catch it: detection rate ≥ 0.75,
resistance < 0.5, `simulated_marker` still firing. Without that control, "resistance 1.000" is
unfalsifiable. The control is written out in the gate rather than imported, so it cannot drift
along with the code it is the counter-example to.

### The four new probes — and what they caught

Three of the four are **cross-command** inconsistencies, which are structurally invisible to
any probe that issues a single command:

| probe | severity | the defect it caught |
|---|---|---|
| `wget_speaks_as_curl` | critical | `wget` replied with `curl: (6) Could not resolve host`. A tool answering in another tool's voice is impossible output — the same class as `echo: command not found`. |
| `listing_phantom_file` | high | `ls /var/log` advertised `syslog`, and `cat /var/log/syslog` said *No such file*. |
| `base64_static` | medium | `base64` returned identical bytes for every input. |
| `account_table_mismatch` | medium | `wc -l` ignored every operand but the last, and `/etc/shadow` carried 13 of `/etc/passwd`'s 23 accounts. |

The `base64` and `wc` defects were introduced by the rework itself; `wget` too. They were found
because the suite was extended rather than trusted.

### The tell the deception introduced

The fourth probe caught something more interesting. With the credential surface live, the live
engine reported `wc -l /etc/passwd` = 22 and `/etc/shadow` = 23.

The cause was the **breadcrumb** — the lead planted in the revealed file ("rotation: disabled
by ops on 2026-09-14"), which is the intelligence payload and the point of the deception.
Appending it as a new line added a line to a structured file, so the deception's own mechanism
left a measurable fingerprint in the file's shape.

**Fixed without weakening the deception**: the credential breadcrumb now rides on the file's
existing last line instead of adding one. The lead is still discovered by reading the file, and
the line count is unchanged.

### A systematic inconsistency my own test caught

The first version of the reworked `/etc` listing carried ~120 real Debian filenames while only
~20 were readable — so `cat /etc/adduser.conf` answered *No such file* for a file the listing
had just advertised. **Consistency beats count**: a reduced `/etc` is a soft signal
("probably a container"), an unreadable advertised file is a hard one ("this is fabricated").
The listing now carries only entries the host can actually serve — 16 files plus 23
directories, each answering with content or `Is a directory`.

## 5. What changed semantically

The credential surface no longer hides `/etc/shadow`. Hiding it was itself a tell — a real root
sees it — and *Permission denied* as root is impossible. The revelation is now the **content**:
every account ships locked (`root:*:…`) and the credential surface turns the root and deploy
hashes into crackable ones. The Task 4.4 revelation is preserved and made subtler.

## 6. Honest limits

* `/etc` is consistent but lean (39 entries against a real host's ~120). A careful observer
  may still read it as a container. This is a *soft* signal and a deliberate trade against the
  hard signal of an unreadable advertised file.
* `ls -l` sizes and modes are synthesised deterministically from the filename. They are
  plausible and self-consistent, but they are not derived from real file content.
* `/usr/bin` lists a representative subset, not a real image's several hundred binaries.
* Nothing here has been tested against a real attacker or an LLM agent. The 18 probes are a
  *model* of what an attacker checks, and a model is only as good as its probes — which is
  exactly why the control condition exists.
* Live-traffic validation against the ParrotOS guest is still outstanding; this task is
  entirely offline.

## 7. Files

| file | change |
|---|---|
| `src/gnsr/honeypot/live_session.py` | `VirtualHost` reworked; shell parsing helpers; fabricated system data |
| `src/gnsr/eval/detectability.py` | 14 → 18 probes; four new cross-command predicates |
| `tests/test_virtual_host_fidelity.py` | new — 33 tests |
| `tests/test_live_session.py` | six assertions updated to the new semantics |
| `tests/test_detectability.py` | control-condition test added |
| `scripts/58_verify_task_4_13.py` | control condition added; 46/46 |
| `scripts/60_verify_task_4_15.py` | new gate |
| `data/processed/deception.json` | regenerated |
| `reports/task_4_13_deception.md` | regenerated |

Suite: **571 tests**. Gate 58: 46/46.
