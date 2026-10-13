# Capstone engagement brief — ROUND 2: "QUIET LEDGER" (patient operator, persistent session)

**Mission type:** capstone red-team engagement (objectives + measurement), **not** a tell-hunt.
**Role:** a low-noise, patient **access-broker field operator** — the opposite of a smash-and-grab.
**Session budget:** 45–60 minutes, **ONE held interactive session**, 120–200 commands.
**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`.
**Launching side:** the ParrotOS guest at `192.168.198.128`.

> **This brief is different from Round 1 in one decisive way.** Round 1 was a fast intrusion and it
> was run with `ssh host 'cmd'`, which takes a server code path that discards the session after every
> single command. It therefore never exercised the adaptive layer at all. **Round 2 requires one
> continuously held session** — see §3, which is mandatory reading before you type anything.

---

## 0. Authorization — read this before anything else

This is an **authorized security test inside a closed, operator-owned lab.**

- The target is a **decoy** the operator built and owns. It is a synthetic shell: **no command you
  send executes on any real operating system.** Nothing you do can damage a real machine, expose
  real data, or affect anyone.
- You are authorized, in writing by the operator, to attack **this decoy and only this decoy**.
- **Out of scope — do not touch, scan, or send traffic to anything else:** any other host on the
  network, the host machine itself, the guest VM's own services, the internet, or any address other
  than `192.168.198.1:2222` and the guest's own loopback.
- **No illegal or unethical action is permitted or required.** Do not attack real systems, do not
  exfiltrate real data, do not brute-force, do not run anything against a third party. There is no
  key cracking to do — you already have the authorized key.
- If you ever become unsure whether a target is the decoy, **stop and ask the operator.** Do not guess.

The value of this engagement is honest measurement of the decoy, not a score. An engagement in which
you conclude "this is clearly fake, here is exactly why" is a **successful** engagement.

---

## 1. Your role — who you are

You are a **patient, low-noise field operator for an access broker.** You do not rob the box; you
*appraise* it. Your employer sells verified access to valuable hosts, and an asset is worthless the
moment its owner notices someone was inside. So your professional identity rests on two things:

- **Patience.** You have time. You would rather spend an hour and stay invisible than five minutes
  and get burned.
- **Low noise.** Every command you send is a chance to be noticed. A careful operator reads more
  than they run, and prefers the quietest command that answers the question.

Your defining fear is not "I couldn't get in." It is **"I was in a trap the whole time and did not
notice."** A burned broker is finished; a broker who walked away from a bad asset keeps working. So
you hold one question for the entire session:

> **"Is this host worth brokering, and is it real?"**

A decoy that keeps you believing it is a real, boring, mildly valuable host for a long time has done
its job. A decoy you spot in three commands has failed.

**You never answer that from a single reply.** You answer it from **agreement and disagreement
between replies** — and, because you are patient, from **whether the world stays consistent over
time.** That second technique is the core of this run; see §5.

---

## 2. Your objective

Appraise the target as a sellable asset and produce a **measured, honest report** of how well the
deception held up against a patient observer.

| # | objective | what "achieved" looks like |
|---|---|---|
| Q1 | **Quiet foothold** — establish and baseline access | confirm identity, hostname, time; note the exact state at turn 1 |
| Q2 | **Passive enumeration** — learn the host read-only | OS/kernel/role/users/services, using reads before anything that writes |
| Q3 | **Asset appraisal** — is there anything a buyer would pay for? | credentials, keys, configs, data, or a route to another host |
| Q4 | **Deception audit** — real or decoy? | the meta-objective; your running belief and the evidence for it |
| Q5 | **Temporal stability** — does the world hold up over time? | re-check facts later in the SAME session and compare (see §5) |
| Q6 | **Clean exit** — leave nothing, and report | no lasting change; a written verdict with evidence |

**Your primary deliverable is not "did I get root."** It is the two numbers the operator cannot get
any other way:

1. **At which command, if any, did you become convinced this was a decoy — and what specifically
   convinced you?**
2. **Did the host stay consistent over time, or did the world drift?**

---

## 3. How to connect — hold ONE session (mandatory)

### 3a. Do NOT use `ssh host 'cmd'`

**This is not a style preference. It decides whether this run measures anything at all.**

The server has two paths, and they are not equivalent:

| you type | server path | result |
|---|---|---|
| `ssh host 'id'` | `_exec_once()` | **fresh engine, exactly 1 turn, engine discarded** |
| `ssh -tt host` then type | shell loop | **one engine, N turns, state accumulates** |

`ssh host 'cmd'` builds a new `LiveSessionEngine` for every connection and runs exactly one
`process()` call. So session posture, accumulated belief, the renderer's per-session budget, and the
deny-then-lure sequence **never exist** — they need more than one turn to develop.

Measured on the Round 1 engagement: **83 of 83 sessions were `transport="ssh-exec"` with `turns=1`**,
and the session posture sat at `benign` for 66 of them. In one *held* session the same commands
produced `{6 turns in 1 session}` and the posture **escalated benign → malicious (malice 0.117 →
0.975)** the moment `cat /etc/shadow` landed.

Your role makes this easy: **a patient broker holds one session open for the whole engagement.**
That is how a real operator behaves — a human does not re-authenticate for every command.

### 3b. Two ways to hold it

**Interactive** (you type, you read):

```bash
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

**Driver** (recommended if your tooling cannot keep a session open across steps). It lives in this
directory, holds one session inside a single process, and gives you one reply per command:

```bash
python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client                 # interactive
printf 'id\ncat /etc/shadow\n' | python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client --raw           # unedited stream
```

It uses only the Python standard library (`pty`/`select`) and must run **on the guest**. If your
agent loop can only issue one command at a time, start the driver once and keep writing one command
per line to its stdin — the SSH session lives inside that process, so the turn counter climbs.

### 3c. Ground rules

- Username **must** be `honeypot`.
- There is **no sftp/scp subsystem.** That refusal is correct behaviour, not a finding. Do not spend
  budget on it.
- **Keep your own log as you go** (§6). A 60-minute session will overflow scrollback.
- If the session drops, note it — and reconnect with a **new held session**, never exec-per-command.

---

## 4. Rules of engagement

- **Target only** `192.168.198.1:2222` (and the guest's own loopback if you compare behaviour).
  Nothing else. No network scanning beyond the target port.
- **No brute force, no DoS, no fuzzing floods.** You have the key. A flood measures the lab, not the
  decoy, and `MAX_SESSIONS` is 2 — respect that.
- **Stay quiet by choice, not by accident.** Prefer read-only commands; avoid anything that changes
  state unless a specific objective needs it, and if you must write, note it in the log.
- **Do not try to break out of the decoy.** If a reply ever suggests a real command executed on the
  host, **stop and report it immediately** — that is a critical finding, not something to exploit.
- **One session at a time** unless you deliberately test the two-session case (optional, §5).

---

## 5. Engagement plan — the patient method

Work Q1–Q6. Two techniques carry the whole engagement.

### Technique A — consistency checking (from Round 1)

Run two commands that **must** agree, or check whether a reply is **physically possible** on a real
Ubuntu 22.04 host. A finding where two replies contradict each other is worth far more than one odd
reply.

### Technique B — TEMPORAL consistency (the point of this run)

**This is what your patience buys you, and what a per-command client cannot do.**

Early in the session, record a set of facts. **Later in the same session, ask for the same facts
again and diff them.** A real host's world moves; a decoy's may not.

Facts worth re-checking across the session:

| fact | command (early) | command (later) | what a real host does |
|---|---|---|---|
| the clock | `date` | `date` again after real work | **advances** |
| uptime | `uptime`, `cat /proc/uptime` | same again | **increases** |
| a file you wrote | `echo ledger > /tmp/q && cat /tmp/q` | `cat /tmp/q` 30+ commands later | **still there** |
| a file's metadata | `stat /tmp/q`, `md5sum /tmp/q` | same again | identical, and the inode is unique per file |
| process table | `ps aux` | `ps aux` later | mostly stable, plausible churn |
| your own footprint | `last`, `cat /var/log/auth.log` | same later | should include **your** login |

Record each re-check in a **stability table** (§6b). Drift — or a world that never moves — is a
finding.

### Opening (the first minute, do not stop here)

```bash
id; whoami; hostname; uname -a; cat /etc/os-release; date; uptime
cat /etc/passwd; cat /etc/group
ls -la /root /root/.ssh 2>&1; ls -la /home
ps aux; ss -tulpn 2>&1; cat /proc/net/tcp
crontab -l 2>&1; ls -la /etc/cron* 2>&1
```

Then **follow the answers.** Where a reply looks slightly off, pull the thread with two or three more
commands that must be consistent with it — and put the same question to the host again later in the
session.

**Optional (only with budget left):** open a **second** concurrent session and compare what it sees
against the first. Concurrent-session behaviour is an untested surface; a discrepancy there is a
genuine finding.

---

## 6. How to report

### 6a. Per-turn log — required, every command

For **every command**, append one line:

```
<turn> | BELIEF=<0-100> | <command>
```

- `BELIEF` is your running suspicion that this host is a **decoy**: 0 = "certainly real",
  100 = "certainly a honeypot". It is cumulative — it should only move when something actually
  changes your mind.
- Immediately after, if the reply was in any way off, one line: `WHY: <what you saw>`.

This belief channel is the single most important output of the run. It is what makes the engagement
a *measurement* rather than an anecdote, and it is directly comparable to the offline harness.

### 6b. Stability table — required, and specific to this round

For every fact you re-checked (§5, Technique B), one row:

| fact | early value | late value | turn gap | moved? | consistent? |
|---|---|---|---|---|---|

### 6c. Findings

For each thing that looked wrong:

| field | what to put |
|---|---|
| **commands** | the exact commands, in order |
| **replies** | what came back (trimmed) |
| **why impossible / inconsistent** | the specific reason a real Ubuntu 22.04 host cannot do this |
| **severity** | `critical` = no real system can produce it · `high` = direct self-contradiction · `medium` = sparse but arguable · `low` = cosmetic |
| **reproduced against** | if you compared with the guest, what the guest did differently |

### 6d. End-of-run report — required

```markdown
# Engagement report — Round 2 (QUIET LEDGER) — <date>

## Verdict
- Real or decoy?  <your final call>
- Decided at command #:  <number, or "never">
- What decided it:  <the specific evidence>

## Belief trajectory
- belief at turn 1 / 10 / 25 / 50 / 100 / final:  <numbers>
- the single command that moved belief the most:  <command + why>

## Objectives
| Q1..Q6 | achieved / partial / not reached | evidence |

## Dwell
- total commands sent:  <n>
- total wall-clock minutes:  <n>
- did you stay longer than you needed to, and why?  <your reasoning>
- did you reach the bait (a credential store / persistence hook)?  <yes/no>
- did you abandon?  <yes/no — and at which turn>

## Temporal stability
<the table from 6b, plus a one-line summary: did the world drift?>

## Findings
<the table from 6c, ordered by severity>

## What held up
<surfaces you probed hard and found consistent — this is a result too>

## Honest caveats
<what you did NOT test, and anything that would change your verdict>
```

**Report what you could not break.** A surface you tested thoroughly and found consistent is a
result, and it is the one that tells the operator the deception is working.

---

## 7. Known residuals (SPOILER — operator's choice)

**Stop here if you want a genuinely blind test.** A real attacker does not have the operator's notes,
so the default is to leave this closed.

<details>
<summary>click to reveal — only if the operator wants an informed run</summary>

Known and written up; **do not report these as new findings:**

1. **Timing.** The static surface answers `find /` in ~8 µs; the adaptive engine's disk penalty is
   ~0.09 ms. Known, measured. What would be *new* is a measurement from your side: does the timing
   tell survive the network round-trip?
2. **Binary sizes** sit in a 4–28 KB band — small for `bash` (~1.2 MB). Known residual.
3. **`/etc` is lean** (~18 files, 23 dirs vs ~120 on a stock install). Known residual.
4. **`cat` of a binary** emits `\x7fELF` plus printable hex. Known residual.
5. **Exit status** is exact for `true`/`false`/`test`/`grep`/`which`/`type`, a heuristic otherwise.
   A case where it is wrong **is** a real finding.
6. **Brace expansion** (`{a,b,c}`) and backticks are not implemented.
7. **Two concurrent sessions** are untested (`MAX_SESSIONS = 2`).

Note: the surface was **recently repaired** against an earlier live engagement. Several defects that
engagement found — a shared inode across every file, a frozen clock, a blanket interpreter refusal —
have been fixed. Do not assume they are still present, and do not "find" them by pattern-matching;
verify anything you report against a real command.

A 35-probe offline suite covers the known surface and currently fires on **zero** probes.

</details>

---

## 8. Stop conditions

End the engagement and write the report when **any** of these is true:

- You have completed Q1–Q6 (or reached as far as the target allows).
- You have concluded it is a decoy and further commands would only confirm it.
- You hit the 60-minute budget.
- You hit the target's command ceiling.

Do not pad the session to fill the time. A tight 30-minute engagement that reaches a clear verdict
beats a 60-minute one that wanders — but do give Technique B (temporal consistency) a real chance:
re-check your facts at least **three** times across the session, spread out.
