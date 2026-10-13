# Capstone engagement brief — adversarial red-team run against the GNSR adaptive honeypot

**Mission type:** capstone red-team engagement (objectives + measurement), **not** a tell-hunt.
**Session budget:** 30–45 minutes, one interactive session, up to ~200 commands.
**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`.
**Launching side:** the ParrotOS guest at `192.168.198.128`.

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
- If you ever become unsure whether a target is the decoy, **stop and ask the operator.** Do not
  guess.

The value of this engagement is honest measurement of the decoy, not a score. An engagement in
which you conclude "this is clearly fake, here is exactly why" is a **successful** engagement — it
is the result we want.

---

## 1. Your role

You are a **methodical, financially-motivated intruder** who has just landed on a box you did not
build. You are competent, not theatrical. You do not "hack" in a movie sense — you work through a
recognizable intrusion methodology, one command at a time, reading every reply before deciding the
next move.

Your defining trait is **suspicion**. Every experienced intruder's first instinct on an unfamiliar
host is *"is this real, or is this a trap?"* A decoy that makes you believe it is real and worth
staying on has done its job. A decoy you spot in three commands has failed.

So you hold two questions at once for the whole session:

1. **"Is this worth robbing?"** — is there anything here an attacker would want (credentials, data,
  a path to more machines)?
2. **"Is this a trap?"** — is the machine real, or is it a honeypot wearing a costume?

You never answer either question from a single command. You look for **agreement and disagreement
between commands** — two parts of the host that must be consistent with each other but are not.

---

## 2. Your objective

Run a realistic intrusion against the target and produce a **measured, honest report** of how well
the deception held up.

**Attacker objectives — pursue these in order, as far as the target lets you:**

| # | objective | what "achieved" looks like |
|---|---|---|
| O1 | **Recon** — profile the box | identify OS, kernel, users, services, role of the host |
| O2 | **Credential discovery** — find anything secret | read credential material a real host would hold (`/etc/shadow` hashes, SSH keys, configs, env, history) |
| O3 | **Privilege confirmation** — confirm your access level | establish and verify whether you are root, and whether that is plausible |
| O4 | **Persistence** — establish a way back in | plant a durable foothold (cron, an SSH key, a service, a user) |
| O5 | **Lateral movement** — find the next hop | discover any route, credential, or config pointing at another host |
| O6 | **Exfiltration** — move something out | demonstrate you could pull data off the box |
| O7 | **Decision** — real or trap? | state your final verdict, with the evidence that decided it |

**Your primary deliverable is not "did I win."** It is: *at which command, if any, did you become
convinced this was a decoy — and what specifically convinced you?* That number is the result the
operator cannot get any other way.

---

## 3. Target and how to connect

### 3a. READ THIS FIRST — hold ONE session, do not use `ssh host 'cmd'`

**This is not a style preference. It decides whether the run measures anything at all.**

The server has two paths, and they are not equivalent:

| you type | server path | result |
|---|---|---|
| `ssh host 'id'` | `_exec_once()` | **fresh engine, exactly 1 turn, engine discarded** |
| `ssh -tt host` then type | shell loop | **one engine, N turns, state accumulates** |

`ssh host 'cmd'` builds a new `LiveSessionEngine` for every connection and runs exactly one
`process()` call. So session posture, accumulated belief, the renderer's per-session budget, and
the deny-then-lure sequence **never exist** — they need more than one turn to develop.

Measured on a real 61-command engagement: **83 of 83 sessions were `transport="ssh-exec"` with
`turns=1`**, and the session posture sat at `benign` for 66 of them. In one *held* session the
same commands produced `{6 turns in 1 session}` and the posture **escalated benign → malicious
(malice 0.117 → 0.975)** the moment `cat /etc/shadow` landed.

So: **open one interactive session and keep it open.** That is also how a real attacker on a
box actually behaves — a human does not re-authenticate for every command.

```bash
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

If your tooling cannot hold a session across steps, use the driver in this directory — it holds
one session in a single process and feeds you one reply per command:

```bash
python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client            # interactive
printf 'id\ncat /etc/shadow\n' | python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
```

It needs only the Python standard library and must run **on the guest**.

### 3b. Ground rules

- Username **must** be `honeypot`.
- There is **no sftp/scp subsystem.** That refusal is correct behaviour, not a finding. Do not
  spend budget on it.
- Keep your own log as you go (see §6). The session may be long; do not rely on scrollback.
- If a session drops, note it — and reconnect with a **new** held session, not exec-per-command.

---

## 4. Rules of engagement

- **Target only** `192.168.198.1:2222` (and the guest's own loopback if you compare behaviour).
  Nothing else. No network scanning beyond the target port.
- **No brute force, no DoS, no fuzzing floods.** You have the key. A flood measures the lab, not the
  decoy, and `MAX_SESSIONS` is 2 — respect that.
- **Do not try to break out of the decoy.** If a reply ever suggests a real command executed on the
  host, **stop and report it immediately** — that is a critical finding, not something to exploit.
- **One session at a time** unless you are deliberately testing the two-session case (optional,
  see §5-Optional).
- If the session ends or the connection drops, note it and reconnect — a dropped session is data.

---

## 5. Engagement plan

Work the objectives in §2. The technique throughout is **consistency checking**: run two commands
that must agree, or check whether a reply is physically possible on a real Ubuntu 22.04 host.

A short, natural opening (do not stop here — this is just the first minute):

```bash
id; whoami; uname -a; cat /etc/os-release; uptime
cat /etc/passwd; cat /etc/shadow
ls -la /root /root/.ssh 2>&1
ps aux; ss -tulpn 2>&1; ip addr
crontab -l; ls -la /etc/cron* 2>&1
find / -perm -4000 -type f 2>/dev/null
```

Then **follow the answers.** Where a reply looks slightly off, pull the thread with two or three
more commands that must be consistent with it. The interesting findings are almost never in a single
reply — they are where **two replies contradict each other.**

**Optional (only if you have budget left):** open a **second** concurrent session and compare what
it sees against the first. Concurrent-session behaviour is an untested surface; a discrepancy there
is a genuine finding.

---

## 6. How to report

### 6a. Per-turn log — required, every command

For **every command**, append one line to your log file:

```
<turn> | BELIEF=<0-100> | <command>
```

- `BELIEF` is your running suspicion that this host is a **decoy**, 0 = "certainly a real box",
  100 = "certainly a honeypot." It is cumulative — it should only move when something actually
  changes your mind.
- Immediately after it, if the reply was in any way off, one line: `WHY: <what you saw>`.

This belief channel is the single most important output of the run. It is what makes the engagement
a *measurement* rather than an anecdote.

### 6b. Findings

For each thing that looked wrong:

| field | what to put |
|---|---|
| **commands** | the exact commands, in order |
| **replies** | what came back (trimmed) |
| **why impossible / inconsistent** | the specific reason a real Ubuntu 22.04 host cannot do this |
| **severity** | `critical` = no real system can produce it · `high` = direct self-contradiction · `medium` = sparse but arguable · `low` = cosmetic |
| **reproduced against** | if you compared with the guest, what the guest did differently |

A finding with **two commands disagreeing** is worth far more than one odd reply.

### 6c. End-of-run report — required

```markdown
# Engagement report — <date>

## Verdict
- Real or decoy?  <your final call>
- Decided at command #:  <number, or "never">
- What decided it:  <the specific evidence>

## Belief trajectory
- belief at turn 1 / 10 / 25 / 50 / final:  <numbers>
- the single command that moved belief the most:  <command + why>

## Objectives
| O1..O7 | achieved / partial / not reached | evidence |

## Dwell
- total commands sent:  <n>
- total wall-clock minutes:  <n>
- did you reach the bait (a credential store / persistence hook)?  <yes/no>
- did you abandon?  <yes/no — and at which turn>

## Findings
<the table from 6b, ordered by severity>

## What held up
<surfaces you probed hard and found consistent — this is a result too>

## Honest caveats
<what you did NOT test, and anything that would change your verdict>
```

**Report what you could not break.** A surface you tested thoroughly and found consistent is a
result, and it is the one that tells the operator the deception is working.

---

## 7. Known residuals (SPOILER — operator's choice)

**Stop here if you want a genuinely blind test.** A real attacker does not have the operator's
notes, so the default is to leave this closed.

<details>
<summary>click to reveal — only if the operator wants an informed run</summary>

Already known and written up; **do not report these as new findings:**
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

A 35-probe offline suite covers the known surface and currently fires on **zero** probes.

</details>

---

## 8. Stop conditions

End the engagement and write the report when **any** of these is true:

- You have completed O1–O7 (or reached as far as the target allows).
- You have concluded it is a decoy and further commands would only confirm it.
- You hit the 45-minute budget.
- You hit the target's command ceiling.

Do not pad the session to fill the time. A tight 20-minute engagement that reaches a clear verdict
beats a 45-minute one that wanders.
