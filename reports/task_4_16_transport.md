# Task 4.16 — Transport-layer fidelity: the banner, the prompt, and a leak

**Status:** complete. Gate `scripts/61_verify_task_4_16.py`, **64/64**, including live validation.

**Six tells, three of them critical. Two of the six were found only by a real client.**

---

## 1. Why this task exists

Tasks 4.13 and 4.15 measured the *command surface* — the reply to a command an attacker sends.
That instrument reported fingerprinting resistance 1.000 and both gates were green.

Then the SSH transport was read. The **login banner** is not a command reply. It is written by
the transport, before the first command exists, and no probe in the 18-probe suite could ever
have seen it. What it said was:

```
GN-SR isolated simulated honeypot
Granular (rough/fuzzy) + semantic + ATT&CK KG. SLM ranking is offline.
No command runs on the host. Type help for commands.
```

That is a **critical** tell: it names the project, uses the word `simulated`, and states that
no command runs on the host — delivered in the first bytes of the session, before the attacker
has spent a single command. The suite's 1.000 was true and useless, because the instrument was
measuring a surface the attacker never had to reach.

This is the generalisable lesson, and it is the third time this project has learned a version
of it: **the instrument defines the finding.** A measurement is only as good as the surface it
covers, and a perfect score on a narrow surface is worse than a mediocre score on a wide one,
because it invites confidence it has not earned.

## 2. The four tells

| # | severity | tell | why it is impossible or fatal |
|---|---|---|---|
| 1 | **critical** | The banner named the project, said `simulated`, and said `No command runs on the host`. | No real sshd prints this. It is impossible output, and it is self-contradicting: the banner itself came from something running. |
| 2 | **critical** | The defender's `[intent]` and `[defender]` lines were written to the **client's terminal**, unconditionally. | The attacker could read the inferred tactic, its confidence, the action chosen, whether deception was applied, and the latency. Deception is impossible against an attacker who can read the deceiver's reasoning. |
| 3 | medium | The prompt was `root@web-01:/root$ `. | bash renders `\$` as `#` for root and `\w` renders `$HOME` as `~`. Correct is `root@web-01:~# `. Two independent mistakes in eleven characters. |
| 4 | medium | `ssh host 'whoami'` was refused with *"Only an interactive simulated PTY shell is supported."* | An exec request is one of the first probes an attacker issues. Refusing it is both a tell (the message names the simulation) and an invitation to keep probing. |

Tell 2 is worth dwelling on. `--verbose` was checked first, on the assumption the telemetry was
debug output — it is not; it only affects logging. The writes were unconditional. The
`[intent]` line was also **unterminated**, so it merged with the `[defender]` line into one
garbage row on the attacker's screen. That is the same defect Task 4.11 had to fix in the
Cowrie backend, where it produced a false 100% adaptation rate — found twice, in two transports,
because the fix was applied to one and not the other.

## 3. The fixes

**Banner → the real Ubuntu MOTD.** A genuine Ubuntu 22.04 login banner, and every figure in it
is consistent with the synthetic host the command layer serves: `ps aux` reports the same
process count, `df -h` the same disk usage, `ip addr` the same address. An inconsistency between
the banner and the shell would be exactly the cross-command tell Task 4.15 added probes for.

**Telemetry → opt-in, default off.** `operator_telemetry=False` on both `_interactive_process`
and `start_server_async`; `--operator-telemetry` on the demo script prints a warning when it is
on. Nothing is lost: the same data already reaches the operator through the dashboard event
hub, and the gate asserts both halves — the client gets nothing, the hub gets everything.

The flag is kept rather than deleted because the Task 4.9/4.11 Cowrie comparison uses these
lines to tell the adaptive endpoint apart from stock Cowrie. It is a **measurement instrument**,
not honeypot behaviour, and the difference is now explicit in the API.

**Prompt → what bash actually renders.** `shell_prompt(user, hostname, cwd)` implements
`\u@\h:\w\$` including the two details that are easy to get wrong: `#` for root, and `~` for
`$HOME` — including a subdirectory of it as `~/sub`.

**Exec → served.** `ssh host 'whoami'` now takes the identical path an interactive command
does, so classification and deception apply unchanged; only the response is written. No banner,
no prompt, no telemetry — which is what a real sshd does for an exec request, and why it is a
separate function rather than a branch in the shell loop. Subsystems (`sftp`) are still refused,
and the refusal now reads the way sshd's does.

**Terminal type → no longer a gate.** Real sshd accepts any `TERM`. Refusing `xterm-kitty`,
`screen` or `tmux` was itself a fingerprint. The only remaining refusal is a channel with no PTY
at all.

## 4. The instrument was extended, again

Four **transport probes** were added — evaluated against the session preamble (banner + first
prompt) rather than a command reply:

| probe | severity |
|---|---|
| `banner_self_disclosure` — the banner names the decoy (`honeypot`, `decoy`, `simulated`, `canary`, `tarpit`, `emulat`) | critical |
| `banner_admits_no_execution` — the banner says nothing runs | critical |
| `root_prompt_uses_dollar` — a ROOT prompt ending in `$` | medium |
| `root_prompt_shows_home_literally` — a root prompt showing `/root` rather than `~` | medium |

The suite is now **22 probes** (18 command + 4 transport) and both responders fire on zero:

| responder | probes | tells | **resistance** |
|---|---|---|---|
| `VirtualHost` (static) | 22 | 0 | **1.000** |
| live engine (adaptive) | 22 | 0 | **1.000** |

### The control, and backward compatibility

`run_probes` was extended with an optional `preamble`. Two properties are asserted:

* **The control still fires.** Against the pre-4.16 transport, all four transport probes fire.
  As in Task 4.15, a probe suite reporting 1.000 right after you fix what it measures is
  evidence of blindness until proven otherwise.
* **A preamble-less run is unchanged.** 18 probes, and the same denominator as Task 4.13. The
  report's `weight_total` now comes from the probe set actually run rather than a module
  constant — a hardcoded denominator would have silently mis-scaled every resistance figure the
  moment a second family existed. `DetectabilityReport` defaults that field to the command-probe
  total, so a hand-built report cannot score as perfectly stealthy by omission.

## 5. Live validation over the real wire

The offline work was asserted against the banner and prompt *functions*, which the server
calls, so the server cannot drift from the probe. That is not the same as the bytes on the wire,
and the difference caught **two more defects that no offline probe could have reached.**

### 5.1 `ssh -vv` reported `AsyncSSH_2.24.1` — critical

```
debug1: Remote protocol version 2.0, remote software version AsyncSSH_2.24.1
```

A real Ubuntu 22.04 host reports `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`. The identification string
is sent **before authentication, before the banner, before anything** — so the honeypot was
identified to any client running `ssh -v` before it had a chance to deceive anyone.

No offline probe could see it, because **the library emits that string, not this module.** The
fix is `server_version=SERVER_VERSION` on `create_server`, plus a new transport probe
(`identification_string_discloses_framework`, critical) that checks for `AsyncSSH`, `paramiko`,
`libssh`, `Twisted`, `Cowrie`, `dropbear` and `Go`'s `crypto/ssh`.

Verified live after the fix: `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10`.

### 5.2 An offline-written check produced an impossible reply — medium

`ssh -tt host < file` sends an **empty `TERM`**, because there is no local terminal to take it
from. The check written in §3 — "no PTY was requested" — fired on that, and the client got:

```
PTY allocation request failed on channel 0
```

Real sshd runs the shell whether or not a PTY was allocated, and whatever `TERM` says. So the
"fix" was itself a tell, and it was invisible offline because the test double always had a
terminal type. The gate now serves a shell with `term_type=None` and asserts no offline-invented
refusal is emitted.

### 5.3 The capture

Captured from the ParrotOS guest (192.168.198.128) against the honeypot on the host
(192.168.198.1:2222), one interactive session, 62 commands, committed as evidence:

| property | value |
|---|---|
| identification string | `OpenSSH_8.9p1 Ubuntu-3ubuntu0.10` — names no framework |
| line endings | **392 CRLF pairs, zero bare LF** |
| prompts | 63, every one `root@web-01:~#` (`#` for root, `~` for `$HOME`) |
| commands parsed into clean reply pairs | 62 / 62 |
| probe-command coverage | **18 / 18** |
| defender telemetry in the transcript | **none** |
| self-disclosure in the transcript | **none** |
| **probes fired** | **0 of 23** |
| **fingerprinting resistance** | **1.000** |

The one `command not found` in the transcript is `route -n`, and it is *correct*: net-tools is
not installed on Ubuntu 22.04 by default. The three occurrences of the string `honeypot` are
from the probe battery's own `echo honeypot-probe`, not from the honeypot.

### 5.4 What the capture still does not cover

* **Timing.** The defender answers in ~5 ms, consistently, and a real interactive host is not
  that regular. A latency-distribution probe would be a reasonable addition.
* **Concurrency.** `MAX_SESSIONS = 2`. Behaviour under more simultaneous clients is untested.
* **A long engagement.** 62 commands in one session, against a real attacker's hours.
* **KEX / cipher negotiation.** Not probed; the client accepted the defaults.
* **The Cowrie comparison harness remains instrumented by design** (§3). Its telemetry is the
  measurement channel and `scripts/55` documents it — but it is a research endpoint, not a
  deployment, and that distinction should travel with its numbers.

## 6. Files

| file | change |
|---|---|
| `src/gnsr/honeypot/ssh_server.py` | `session_banner`, `shell_prompt`, `_exec_once`, `_command_event`, `_write_operator_telemetry`; telemetry opt-in; exec served |
| `src/gnsr/eval/detectability.py` | `PREAMBLE_PROBES`; `run_probes(preamble=...)`; `weight_total` on the report |
| `scripts/57_deception_study.py` | probes the real transport preamble, built from the server's own functions |
| `scripts/47_ssh_honeypot_demo.py` | `--operator-telemetry` flag with a warning |
| `scripts/58_verify_task_4_13.py` | denominator taken from the report |
| `scripts/61_verify_task_4_16.py` | new gate |
| `tests/test_ssh_server.py` | exec served; default is clean; opt-in is terminated; prompt and banner pinned |
| `tests/test_detectability.py` | transport family tests |
| `scripts/62_validate_live_transport.py` | parses the live capture and runs the full suite against it |
| `data/processed/live_transport_transcript.txt` | the raw capture, committed as evidence |
| `data/processed/live_transport.json` | the parsed transport facts and the live resistance figure |
| `reports/task_4_16_transport.md` | this report |

Suite: **582 tests**. Gates: 58 → 46/46, 59 → 30/30, 60 → 40/40, 61 → **64/64**.
