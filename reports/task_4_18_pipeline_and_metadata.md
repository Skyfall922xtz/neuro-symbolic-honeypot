# Task 4.18 — The pipeline, the distro metadata, and the `LISTED ⇒ ANSWERABLE` rule

**Status:** complete. Gate `scripts/66_verify_task_4_18.py`, **76/76**. Live-validated over the
real SSH transport from the ParrotOS guest.

**Source:** a *second* AI attacker was set against the honeypot and produced its own report.
Seven findings; six reproduced against the build. One was a false positive, and one was
misclassified as a false positive — both are recorded in §5.

---

## 1. Why this task exists

Tasks 4.13–4.17 measured and repaired the deception surface. Then a second adversarial agent,
run blind, found seven more tells — several in places the 34-probe suite could not look. The
honest reading is not "the earlier work failed"; it is that **the instrument defines the
finding** (the standing rule, now at its fourth occurrence). Each round widens the surface
under test, and each widening finds things the previous width could not express.

The single most valuable finding is the first one, because it is not about a command at all.

---

## 2. The findings

| # | severity | evidence | root cause |
|---|---|---|---|
| 1 | **critical** | `ls /usr/bin` → 91 entries; `ls /usr/bin \| wc -l` → **0** | `ls` returned a space-joined string with no trailing newline, so the pipe's reader counted zero |
| 2 | **critical** | `/etc/os-release` says Ubuntu; `/etc/debian_version` and `/var/lib/dpkg/status` → **No such file** | the surface claimed a distro whose defining metadata it did not have |
| 3 | **critical** | `/proc/uptime` readable; `/proc/stat`, `/proc/net/tcp`, `/proc/1/cmdline` → **No such file** | `_PROC_FILES` carried 6 entries out of the ~20 a kernel exposes |
| 4 | **high** | `stat` → `22491`, mode `4755`; `file` → **ASCII text** | `file` was hardcoded to return `"ASCII text"` for every path |
| 5 | **high** | `which bash` → `/usr/bin/bash`; `bash --version` → **command not found**; `ls -l /usr/bin/bash` → `-rw-r--r-- deploy deploy` | `bash` was listed but never dispatched, and `_ls_long` assigned owner/mode from a hash |
| 6 | **high** | `grep honeypot /etc/passwd` → nothing, while a live session runs as `honeypot` | the account the service authenticates did not exist |
| 7 | medium | `readlink /bin` → `/bin` | `readlink` was implemented as "resolve to absolute", which is the opposite of what it does |

---

## 3. The fix that matters most: the pipeline

`ls` returned `"awk  bash  cat"` — a terminal-shaped listing. A terminal adds the line breaks,
so a *human* sees three lines; a **pipe** does not, so `wc -l` counted zero newlines and
printed `0`. The host was contradicting its own pipe.

The fix is a named boundary:

```python
def _stream(text: str) -> str:
    """A program's stdout as the NEXT pipeline stage receives it: newline-terminated."""
    if not text or text.endswith("\n"):
        return text
    return text + "\n"
```

applied between stages only — the final stage is left alone, because the transport terminates
the reply itself. `_answer` also now takes `piped: bool`, because real tools behave
differently when their stdout is a pipe. The most visible case is `ls`: one entry per line to
a pipe, aligned columns to a terminal.

**One second-order bug this exposed.** Once the boundary existed, `cat FILE | wc -l` and
`wc -l FILE` disagreed by one for any file without a trailing newline — a *new* contradiction
introduced by the fix. `_wc` now counts with `splitlines()` rather than `str.count("\n")`, so
both paths give the reader's answer. The gate asserts the agreement directly for four files.

---

## 4. The `LISTED ⇒ ANSWERABLE` invariant

Finding 5 is the interesting one because it is a *class*, not an instance. `ls /usr/bin`
advertised `bash`; `which bash` resolved it; `bash --version` answered "command not found".
Three commands disagreeing about whether the shell the box is running exists.

The invariant now enforced: **anything the host names must answer something.** It is checked
in the gate by iterating every entry of `ls /usr/bin` and requiring a non-"not found" reply:

```python
unanswered = [name for name in host.run("ls /usr/bin").split()
              if "command not found" in host.run(f"{name} --version")]
```

Three mechanisms enforce it:
- `bash`/`sh`/`dash`/`zsh` are now real interpreters — `--version` answers, `-c <script>`
  runs through the same command table (so `bash -c "cat /etc/passwd | nc …"` works, which is
  the exfiltration shape), bare returns `''`.
- `_VERSION_BANNERS` answers `--version` for 24 tools. A version flag needs no terminal and is
  the first thing anyone runs to fingerprint a box; refusing it is a tell.
- `_unknown_binary()` is the last resort: a name the host *claims* to have gets an honest
  refusal, and only a genuinely absent name gets "not found".

`which` and `type` read the same table, so existence claims cannot disagree with each other
either. `which foo` now prints nothing, which is what it does on a real host.

---

## 5. Two corrections to the attacker's report

Recording these because a report that is 6/7 right still needs the seventh named.

**False positive — `/bin` and `/sbin`.** The agent concluded that `ls /bin` answering "No such
file" was *correct* on Ubuntu 22.04, reasoning that usrmerge removed those directories. That
is backwards: usrmerge made them **symlinks**, so `ls /bin` follows into `/usr/bin` and
works, and `readlink /bin` prints `usr/bin`. The tell was real; the agent talked itself out of
it. It is now a probe (`usrmerge_symlink_missing`).

**Misread — `bash`'s size.** The agent listed "too small" alongside "not executable" and "not
root-owned". The mode and owner were genuine and are fixed. The size is a weaker claim: the
fabricated sizes are deterministic and in the 4 KB–28 KB band, which is small for `bash`
(~1.2 MB) but not impossible for a stripped static tool. It is left as a known residual (§6)
rather than fixed, because materialising realistic bodies for ~110 binaries on every command
would cost ~50 MB of string building per keystroke.

---

## 6. Known residuals

- **Binary sizes** are in the 4 KB–28 KB band. A `bash` of 19 KB is implausible to anyone who
  knows real sizes. Fixing it properly means not materialising bodies in `_virtual_files()` at
  all — a refactor, not a constant.
- **`cat` of a binary** emits `\x7fELF` followed by printable hex rather than real byte noise.
  `file` now reports ELF correctly, so `file` and `stat` agree, but `xxd`/`od` would not.
- **Timing** remains unmeasured (the defender answers in a consistent ~5 ms; a real host is
  not that regular). This is the largest remaining transport gap.
- **`/etc` is consistent but lean**: 17 files and 23 directories, against ~120 on a stock
  install. Task 4.15's rule — readable ⇔ listed — is satisfied; the reduced count is a soft
  signal, not a contradiction.

---

## 7. The instrument: 29 command + 5 transport probes

Seven new probes, all cross-command, all requiring **both halves** of a contradiction so a
responder that merely lacks a command is never flagged:

| probe | severity | requires |
|---|---|---|
| `pipeline_lost_the_listing` | critical | a listing AND a zero count |
| `distro_claims_ubuntu_without_debian_metadata` | critical | an Ubuntu claim AND absent Debian metadata |
| `proc_view_is_split` | critical | a readable `/proc` file AND a missing one |
| `file_type_contradicts_mode` | high | an executable mode AND an "ASCII text" verdict |
| `which_fabricates_paths` | high | a resolved path for a name that cannot exist |
| `system_binary_not_executable` | high | a resolved path AND a non-executable mode |
| `usrmerge_symlink_missing` | medium | a `readlink` answer equal to the link's own path |

Each is asserted twice in the gate: it must fire on the pre-fix reply, and it must stay silent
when the command is simply absent.

### Live result

One 52-command session from the ParrotOS guest, re-captured against this build:

| property | value |
|---|---|
| identification | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` — names no framework |
| line endings | CRLF preserved |
| prompts | 103, every one `root@web-01:~#` |
| commands parsed | 52 / 52 |
| probe coverage | **29 / 29** |
| telemetry / self-disclosure | none / none |
| **probes fired** | **0 of 34** → **resistance 1.000** |

---

## 8. The convention this task adds

**A gate must not break when the instrument improves.**

Three checks — in gates 58 and 60, and in a unit test — scored a *fixed* control responder by
detection **rate**. The control predates most of the suite, so every probe added mechanically
lowers its rate, and Task 4.18's seven additions tripped all three. None of the failures said
anything about the system; they said the denominator had changed.

All three now assert an **absolute count** of tells plus the specific probes the control was
written to fail. The rule generalises: **a rate is only meaningful when the denominator is
fixed. Gate a count and the named items, and let the rate be reported rather than asserted.**

The same failure mode had already appeared twice for probe *counts* (`len(PROBES) == 18`), so
this is its second form. Both are now written down.

Related, and also from this task: **the live battery is generated, not maintained.** It had
silently fallen behind once (18 commands while the suite had 22). `scripts/65_build_live_battery.py`
now derives it from `PROBES`, so the failure mode is gone rather than re-fixed. Derive, do not
maintain.

---

## 9. Artifacts

| file | what |
|---|---|
| `src/gnsr/honeypot/live_session.py` | `_stream`, `piped`, `_wc` line counting, `/etc/debian_version`, dpkg database, `dpkg -l`, `/proc` population, usrmerge symlinks, `_VERSION_BANNERS`, interpreters, `_unknown_binary`, `file`/`readlink`/`realpath`, the `honeypot` account, `ssh-keygen` |
| `src/gnsr/eval/detectability.py` | 7 cross-command probes (29 command + 5 transport total) |
| `scripts/65_build_live_battery.py` | the battery, derived from the probe set |
| `scripts/66_verify_task_4_18.py` | this gate, 76/76 |
| `tests/test_virtual_host_fidelity.py` | 15 new tests |
| `data/processed/live_battery.txt`, `live_transport_transcript.txt`, `live_transport.json` | live evidence |

Suite: **629 tests** (was 615). Gates 58: 47/47, 59: 30/30, 60: 40/40, 61: 64/64, 64: 104/104.
