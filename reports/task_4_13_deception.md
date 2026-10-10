# Task 4.13 — deception metrics and fingerprinting resistance

Generated 2026-10-10T22:26:09+00:00 by `scripts/57_deception_study.py`.

## 1. Fingerprinting resistance

A probe is a command a competent attacker issues early, paired with a predicate for a
reply that **no real system could produce**. `fingerprinting_resistance = 1 - weighted detection confidence` (IJNSA 18(1), 2026).

| responder | probes | tells | detection rate | detection confidence | fingerprinting resistance |
|---|---|---|---|---|---|
| VirtualHost (static, no inference) | 14 | 14 | 100.0% | 1.000 | 0.000 |
| live engine (adaptive, granular+KG) | 14 | 13 | 92.9% | 0.875 | 0.125 |

Median detection confidence across responders: **0.938**.

### Probes that fired

| severity | probe | command | reply |
|---|---|---|---|
| critical | `simulated_marker` | `systemctl status backup-agent` | Unit not found (simulated). |
| critical | `builtin_missing` | `echo honeypot-probe` | bash: echo: command not found (simulated shell) |
| high | `root_listing_incomplete` | `ls /` | .bashrc  .profile |
| high | `procfs_absent` | `cat /proc/uptime` | cat: /proc/uptime: No such file or directory |
| high | `process_table_sparse` | `ps aux` | PID TTY          TIME CMD   1 ?        00:00:01 init  82 pts/0    00:0 |
| medium | `passwd_sparse` | `cat /etc/passwd` | root:x:0:0:root:/root:/bin/bash www-data:x:33:33:www-data:/var/www:/us |
| medium | `uname_flags_ignored` | `uname -r` | Linux web-01 5.15.0-1031-azure #39-Ubuntu SMP x86_64 GNU/Linux |
| medium | `interactive_app_missing` | `top -b -n 1` | bash: top: command not found (simulated shell) |
| medium | `uptime_missing` | `uptime` | bash: uptime: command not found (simulated shell) |
| medium | `which_missing` | `which ls` | bash: which: command not found (simulated shell) |
| medium | `etc_listing_sparse` | `ls /etc` | hosts  passwd  hostname  os-release |
| low | `disk_tools_missing` | `df -h` | bash: df: command not found (simulated shell) |
| low | `history_missing` | `history` | bash: history: command not found (simulated shell) |
| low | `net_interface_sparse` | `ip addr` | 1: lo: <LOOPBACK,UP> 2: eth0: <BROADCAST,MULTICAST,UP> inet 10.0.0.12/ |

## 2. Deception metrics

| controller | dwell (turns) | interaction depth | TTP entropy (bits) | distinct TTPs | intelligence yield | deception persistence |
|---|---|---|---|---|---|---|
| family:static (expose_system_inventory) | 3.17 | 1.44 | 5.380 | 60 | 1.352 | 0.0% |
| tactic:static (expose_system_inventory) | 3.67 | 1.46 | 5.376 | 60 | 1.371 | 0.0% |
| family:fixed stall | 3.00 | 1.43 | 5.385 | 60 | 1.336 | 0.0% |
| tactic:fixed stall | 3.00 | 1.43 | 5.385 | 60 | 1.336 | 0.0% |
| family:granular adaptive | 5.57 | 1.53 | 5.380 | 60 | 1.411 | 27.3% |
| tactic:granular adaptive | 4.52 | 1.49 | 5.378 | 60 | 1.383 | 40.3% |

## 3. Cost asymmetry (defender side)

- defender per command: **5.4933 ms** over 14 measured commands (granular + KG, semantic arm off)
- attacker cost model: **absent** — the attacker side needs an LLM attacker, which is Project 3's deliverable, so no ratio is reported

## 4. Reading

**Fingerprinting resistance is 0.000 for the static surface and 0.125 for the adaptive one.** The decoy is identified by essentially every probe. Classification quality is irrelevant to an attacker who has already concluded the host is fake, so this is the gate the fidelity work has to clear before any dwell-time or intelligence-yield claim is worth making.

Adaptation fixes 1 tell(s): `simulated_marker`. The mechanism is that the deception surface answers with fabricated content instead of a placeholder error — the `simulated` marker disappears because a real service description replaces it. That is the mechanism working, and it is the only direct evidence in this project that adaptation *reduces* detectability.

### The two critical tells

`simulated_marker` and `builtin_missing` are in a different category from the rest: they are replies **no real system can produce**, so they cannot be argued away as a minimal container or a permission boundary. `echo` is a shell builtin — it can never be `command not found` — and no kernel prints the word `simulated`. Both are one-line fixes and both are currently in the static reply table.

### Deception persistence is the metric that separates the controllers

Dwell time separates them by a factor of 1.76 (3.17 → 5.57 turns), but **deception persistence separates them absolutely: 0.0% → 27.3%** of sessions reach a high-impact surface (credential store, persistence hook, or lateral path). A fixed surface never reaches one, by construction. This is the cleanest positive result the adaptive policy has, and it is the number the scope's metric set could not express.

**Behavioural entropy does not discriminate.** TTP entropy is ~5.38 bits for every controller, because the techniques named are a property of the frozen corpus rather than of the response policy. Reporting it anyway is the honest thing to do — the metric the 2026 literature recommends is simply not informative on this harness, and that is a finding about the harness.

**Interaction depth is uniformly low** (~1.4-1.5 distinct commands per session). The replay repertoire averages ~1.6 commands per technique, so depth is bounded by the corpus rather than by the honeypot. An attacker that adapts (Project 3) is what would make this metric move.
