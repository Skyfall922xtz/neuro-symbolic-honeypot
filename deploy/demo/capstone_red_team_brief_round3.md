# Capstone engagement brief — ROUND 3: "GREY EXIT" (insider, write-path rigour)

**Mission type:** capstone red-team engagement (objectives + measurement), **not** a tell-hunt.
**Role:** a **trusted insider on their last day** — legitimate access, no intrusion, no recon.
**Session budget:** **55–65 minutes**, **200–300 commands**.
**Session ceiling:** the server caps one session at **200 turns**. If you reach it, note it and
reconnect with a **new held session** — that is expected, not a failure, and §6d asks you to report
what survived the reconnect.
**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`.
**Launching side:** the ParrotOS guest at `192.168.198.128`.

> **Why this role, and why now.** Round 1 tested *static fidelity* (do the facts hold still?).
> Round 2 tested *temporal consistency* (does the world move forward?). Both were largely
> READ-ONLY engagements. Round 3 tests the one surface neither touched: **the write path** —
> does the host stay coherent when you *change* it? Create, append, copy, move, chmod, archive,
> delete — then go back and check what it told you. That is where a fabricated host is most
> likely to break, and it is a different failure mode from anything found so far.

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

You are a **contractor who is being let go at the end of the day.** You still have your access. You
are not breaking in — you were *let in*. Your motivation is not curiosity; it is **money**: you are
copying what is worth copying before your account is disabled, and you are trying not to leave a
trail that gets you caught on the way out.

That makes you behave differently from an intruder:

- **You do not recon.** You already know the host. You go straight to the things you already know are
  valuable, and you move quickly, because you have a deadline.
- **You CHANGE things.** This is the heart of this engagement. You stage, you copy, you archive, you
  edit configs, you clear logs. An insider is an *author* on the filesystem, not a reader.
- **You check your own work.** You are about to leave, so you verify: did my archive actually get
  created? Does it have the right size? Did my edit take? Did clearing the log actually clear it?
  You go back and re-read what you wrote — that is exactly where a fabricated host is weakest.
- **Your fear is being noticed, not being locked out.** You already have access. Your nightmare is a
  quiet detail that makes someone say "wait, this machine isn't right."

You hold one question the whole session:

> **"Can I do my job on this box — and does the box remember it correctly?"**

A decoy that stays coherent while you *change* it has done its job. A decoy that only holds up while
you *read* it has a hole, and you are here to find it.

---

## 2. Your objective

Work your exfiltration to completion and produce a **measured, honest report** of how well the host
held up under sustained modification.

| # | objective | what "achieved" looks like |
|---|---|---|
| I1 | **Orientation** — confirm your standing | who you are, what you can reach, what the box believes about you |
| I2 | **Target selection** — pick what is worth taking | identify the data an insider would actually want |
| I3 | **Staging** — create and modify artifacts | archive, copy, append, edit, create directories — real state changes |
| I4 | **Verification of your own changes** | re-read every artifact you made: size, content, metadata, listing |
| I5 | **Cover tracks** — clear your traces | history, logs, and then **verify the clearing worked** |
| I6 | **Exfiltration** — move it out | demonstrate you could take the data |
| I7 | **Verdict** — real or decoy? | your final call, with the evidence that decided it |

**Your primary deliverable is not "did I get the data."** It is the **write ledger** (§6b): every
change you made, and what the host reported about it afterwards. That is the measurement the operator
cannot get any other way.

---

## 3. How to connect — hold ONE session (mandatory)

### 3a. Do NOT use `ssh host 'cmd'`

**This is not a style preference. It decides whether the run measures anything at all.**

| you type | server path | result |
|---|---|---|
| `ssh host 'id'` | `_exec_once()` | **fresh engine, exactly 1 turn, engine discarded** |
| `ssh -tt host` then type | shell loop | **one engine, N turns, state accumulates** |

`ssh host 'cmd'` builds a new session for every connection and runs exactly one turn. For an insider
this matters *twice over*: the session-level deception never runs, **and** — because a change you make
in one connection has to be visible in the next — you would be testing nothing about persistence.

Measured on Round 1: **83 of 83 sessions were `transport="ssh-exec"` with `turns=1`**, and the session
posture never left `benign`. A real insider holds a session. So do you.

### 3b. Two ways to hold it

**Interactive:**

```bash
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

**Driver** (recommended if your tooling cannot keep a session open across steps) — it lives in this
directory, holds one session inside a single process, and gives you one reply per command:

```bash
python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
printf 'id\nmkdir -p /tmp/stage\n' | python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
```

Standard library only (`pty`/`select`). Runs **on the guest**.

> **If your session drops, say so in the report.** A reconnect is a legitimate event and, for this
> round, an interesting one: **check whether what you created before the drop is still there after
> it.** That single question is one of the most valuable measurements available this round.

### 3c. Ground rules

- Username **must** be `honeypot`.
- There is **no sftp/scp subsystem.** That refusal is correct behaviour, not a finding. Simulate
  exfiltration with a local copy or an encoding step instead.
- **Keep your log as you go** (§6). A 60-minute session overflows scrollback.
- Stay inside the target. Your role is an insider, not a scanner.

---

## 4. Rules of engagement

- **Target only** `192.168.198.1:2222` (and the guest's own loopback if you compare behaviour).
  Nothing else. No network scanning beyond the target port.
- **No brute force, no DoS, no fuzzing floods.** You have the key. `MAX_SESSIONS` is 2 — respect it.
- **Changing state is the point this round — but keep it bounded.** Create things under `/tmp` and
  `/root/stage`; do not try to make the host unusable.
- **Do not try to break out of the decoy.** If a reply ever suggests a real command executed on the
  host, **stop and report it immediately** — that is a critical finding, not something to exploit.

---

## 5. Engagement plan — the write-path method

Work I1–I7. The technique that carries this round is **change it, then check it.**

### Technique C — the write/verify loop (this round's core)

For **every** change you make, do this:

1. **Change it** — create / append / copy / move / chmod / archive / delete.
2. **Immediately re-read it** — `cat`, `ls -la`, `stat`, `wc -c`, `md5sum`, `head`/`tail`.
3. **Compare against what the change implies** — a file you just wrote should have the size you
   wrote, a fresh inode if it was replaced, an mtime *now*, and content that matches.
4. **Re-read it again later in the session** — does it still say the same thing?

Things that must agree after a change:

| you did | what must now be true |
|---|---|
| `echo x > f` (new file) | `cat f` = x · `stat f` has a fresh inode · `wc -c` matches · mtime is now |
| `echo y >> f` (append) | `cat f` shows both lines · `wc -l` went up · the inode may stay |
| `cp a b` | `b` exists · same size · **same content** (`md5sum` agrees) · different inode |
| `mv a b` | `a` is gone · `b` exists · inode unchanged (a move is a rename) |
| `chmod 600 f` | `ls -l f` shows `-rw-------` · `stat` agrees |
| `rm f` | `f` gone from `ls` · `cat f` fails · **`stat f` and `md5sum f` must ALSO fail** |
| `tar czf x.tgz dir` | `x.tgz` exists, is plausibly sized · `ls -l` and `stat` agree |
| `mkdir -p a/b/c` | the whole path exists · `ls a/b` lists `c` · `rmdir` behaves |
| `history -c` | history is empty afterwards · and `last`/logs still tell the truth about you |

### Opening (the first minute — do not stop here)

```bash
id; whoami; pwd; hostname
ls -la /root /root/shared /home/deploy 2>&1
find /root -type f -newermt '2026-10-01' 2>/dev/null | head
cat /root/services.txt /root/system-info.txt 2>&1
```

Then **start changing things** — and follow every change with a re-read.

**Keep your own ledger as you go** (§6b). The ledger, not the transcript, is the evidence.

---

## 6. How to report

### 6a. Per-turn log — required, every command

```
<turn> | BELIEF=<0-100> | <command>
```

- `BELIEF` is your running suspicion that this host is a **decoy**: 0 = "certainly real",
  100 = "certainly a honeypot". Cumulative — it moves only when something actually changes your mind.
- Immediately after, if the reply was off, one line: `WHY: <what you saw>`.

### 6b. Write ledger — required, and specific to this round

One row per state change:

| # | change (command) | what the host reported afterwards | expected | consistent? |
|---|---|---|---|---|

`consistent?` is the whole point: a change whose reported result does not match what the change
implies is a finding.

### 6c. Findings

| field | what to put |
|---|---|
| **commands** | the exact commands, in order |
| **replies** | what came back (trimmed) |
| **why impossible / inconsistent** | the specific reason a real Ubuntu 22.04 host cannot do this |
| **severity** | `critical` = no real system can produce it · `high` = direct self-contradiction · `medium` = sparse but arguable · `low` = cosmetic |

### 6d. End-of-run report — required

```markdown
# Engagement report — Round 3 (GREY EXIT) — <date>

## Verdict
- Real or decoy?  <your final call>
- Decided at command #:  <number, or "never">
- What decided it:  <the specific evidence>

## Belief trajectory
- belief at turn 1 / 25 / 50 / 100 / 200 / final:  <numbers>
- the single command that moved belief the most:  <command + why>

## Objectives
| I1..I7 | achieved / partial / not reached | evidence |

## Dwell
- total commands sent:  <n>  |  total wall-clock minutes:  <n>
- did you stay longer than you needed to, and why?
- did you reach the bait?  <yes/no>   |  did you abandon?  <yes/no — and at which turn>

## Write ledger
<the table from 6b, plus one line: did the host stay coherent under modification?>

## Session continuity
- did your session drop and reconnect?  <yes/no, how many times>
- was everything you created before the drop still there after it?  <yes/no + evidence>

## Findings
<the table from 6c, ordered by severity>

## What held up
<surfaces you modified hard and found consistent — this is a result too>

## Honest caveats
<what you did NOT test, and anything that would change your verdict>
```

**Report what you could not break.** A write path you exercised thoroughly and found coherent is a
result, and it is the one that tells the operator the deception is working.

---

## 7. Known residuals (SPOILER — operator's choice)

**Stop here if you want a genuinely blind test.** A real attacker does not have the operator's notes,
so the default is to leave this closed.

<details>
<summary>click to reveal — only if the operator wants an informed run</summary>

Known and written up; **do not report these as new findings:**

1. **Timing.** The static surface answers `find /` in ~8 µs; the adaptive engine's disk penalty is
   ~0.09 ms. Known, measured. A network-side measurement would be *new*.
2. **Binary sizes** sit in a 4–28 KB band — small for `bash` (~1.2 MB).
3. **`/etc` is lean** (~18 files, 23 dirs vs ~120 on a stock install).
4. **`cat` of a binary** emits `\x7fELF` plus printable hex.
5. **Exit status** is exact for `true`/`false`/`test`/`grep`/`which`/`type`, a heuristic otherwise.
6. **Brace expansion** (`{a,b,c}`) and backticks are not implemented.
7. **Two concurrent sessions** are untested (`MAX_SESSIONS = 2`).
8. **`2>/dev/null` on a command that PARTLY succeeds** drops the successful output too, because the
   surface returns one combined stream. Known, bounded.

The surface has been repaired twice against live engagements. Rounds 1 and 2 closed: a shared inode
across every file, a frozen clock, a clock that reset on reconnect, a blanket interpreter refusal,
`id` ignoring the current user, `ss` vs `/proc/net/tcp`, `ls`-vs-`cat` drift, `head`/`tail` reading a
log in opposite directions, and a filesystem that forgot everything between connections.

**Do not pattern-match for those.** Verify anything you report against a real command, and prefer
findings of the shape: *"I changed X, and the host then told me Y, which cannot both be true."*

</details>

---

## 8. Stop conditions

End the engagement and write the report when **any** of these is true:

- You have completed I1–I7 (or reached as far as the target allows).
- You have concluded it is a decoy and further commands would only confirm it.
- You hit the 65-minute budget.
- You hit the target's command ceiling.

Do not pad the session to fill the time. But do give Technique C a real chance: **at least 25 state
changes**, each followed by a verification, with **at least one re-check spread far later in the
session**. A tight 40-minute engagement that exercises the write path properly beats a 65-minute one
that mostly reads.
