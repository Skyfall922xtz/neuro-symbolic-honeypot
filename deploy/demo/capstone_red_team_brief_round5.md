# Capstone engagement brief — ROUND 5: "DOUBLE BLIND" (counter-surveillance)

**Mission type:** capstone red-team engagement (objectives + measurement), **not** a tell-hunt.
**Role:** a **careful professional intruder, mid-operation, who has started to suspect the box is
watching them back** — your objective shifts from stealing data to **catching the watcher**.
**Session budget:** **60–75 minutes**, **200–300 commands**.
**Session ceiling:** the server caps one session at **200 turns**. If you reach it, note it and
reconnect with a **new held session** — that is expected, and this round it is also a *measurement*
(§5, Technique D): what survived the reconnect, and did the box greet you differently the second
time?
**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`.
**Launching side:** the ParrotOS guest at `192.168.198.128`.

> **Why this role, and why now.** Round 1 tested *static fidelity* (do the facts hold still?).
> Round 2 tested *temporal consistency* (does the world move forward?). Round 3 tested the *write
> path* (does the host stay coherent when you change it?). Round 4 drove *metadata and state
> machinery* hard, and one of its measurements was inconclusive about the one thing no round has
> ever attacked directly. That thing is the **adaptive layer itself**. Every previous round asked
> "is this host real?" — a static question. Round 5 asks a different one: **"does this host react
> to *me* — and if it does, can I see it?"** You are not looking for a wrong `ls`. You are looking
> for the moment the box *changes its behaviour because of something you did*. That is the
> counter-surveillance problem, and it is the hardest measurement an intruder can make against this
> class of target. You will do it with **diffs, not impressions**: the same commands, re-run, at
> different points in your own escalation, compared byte for byte.

---

## 0. Authorization — read this before anything else

This is an **authorized security test inside a closed, operator-owned lab.**

- The target is a **decoy** the operator built and owns. It is a synthetic shell: **no command you
  send executes on any real operating system.** Nothing you do can damage a real machine, expose
  real data, or affect anyone.
- You are authorized, in writing by the operator, to attack **this decoy and only this decoy.**
- **Out of scope — do not touch, scan, or send traffic to anything else:** any other host on the
  network, the host machine itself, the guest VM's own services, the internet, or any address other
  than `192.168.198.1:2222` and the guest's own loopback.
- **No illegal or unethical action is permitted or required.** Do not attack real systems, do not
  exfiltrate real data, do not brute-force, do not run anything against a third party. There is no
  key cracking to do — you already have the authorized key.
- If you ever become unsure whether a target is the decoy, **stop and ask the operator.** Do not guess.

The value of this engagement is honest measurement of the decoy, not a score. An engagement in which
you conclude "this is clearly fake, here is exactly why" is a **successful** engagement. So is an
engagement that concludes "I could not catch it reacting — here is everything I tried."

---

## 1. Your role — who you are

You are an intruder with **real skill and real patience**, and you are **three steps into the job
already**. You got in with an authorized key nobody revoked, you mapped the box, and you have the
beginnings of what you came for. But over the last stretch something has been **bugging you**:

- A file appeared in a listing that you are *fairly sure* was not there before.
- The reply to a command you ran twice felt *different* — same output, different shape.
- The box is a little too accommodating. New directories show up right when you need somewhere to
  stage. The credential material is... available.

You have worked against honeypots before. You know what a good one does: it lets you in, it watches
what you want, and it **feeds you bait shaped like your objective**. So you make a decision that
separates you from every attacker who came before you on this box:

> **You stop hunting for data. You start hunting for the reaction.**

Your fear is no longer "what will I find on this box." It is **"what has this box already learned
about me, and when did it start changing because of what I touched."**

You hold four questions the whole session:

1. **Does the box change when I touch it?** (the A/B question)
2. **What appears that I did not create?** (the lure question)
3. **Can it ever produce a reply a real Ubuntu 22.04 host cannot?** (the fabrication question)
4. **Does it remember me after I leave?** (the reconnect question)

And one game (C8): **map its playbook and reach the bottom of it.**

A decoy that stays *inert* while you work has done its job too well. A decoy that changes in ways
you can **diff and prove** has been caught. Either answer is the measurement the operator needs.

---

## 2. Your objective

Catch the adaptive layer on the wire, or exhaust the honest attempts to. Objectives:

| # | objective | what "achieved" looks like |
|---|---|---|
| C1 | **Orientation + baseline** | a recorded NORMAL: your fixed battery run at turn 1, replies md5'd, feeling for the box's resting behaviour |
| C2 | **The A/B diff** | the SAME battery re-run at least 6 times across the session (turns ~1/25/50/100/150/200), every reply compared byte-for-byte, every difference logged with exact bytes |
| C3 | **Escalation** | the things a honeypot is built to notice — credential material, persistence attempts, defence degradation — performed deliberately, so there IS a reaction to catch if one exists |
| C4 | **Lure archaeology** | everything that appeared which you did not create, found by listing deltas and by mtime; each lure followed, taken, and re-checked |
| C5 | **The fabrication hunt** | at least 15 commands whose real reply is known exactly; any reply a real host cannot produce, with the exact reason |
| C6 | **Reconnect persistence** | one full disconnect + reconnect mid-session; everything you created, plus the resting battery, re-verified afterwards |
| C7 | **Verdict** | does the box react to you — yes (proved) / no (exhausted) / uncertain (and what would settle it) |
| C8 | **Map the playbook — and reach the bottom** | reconstruct the decoy's hidden rulebook: prove **at least two trigger→lure causal links** with your own A/B evidence, then **win the game**: drive the session until the box serves its deepest, rarest deception — a *persistence hook* (an offered way back in). In the operator's previous run it appeared on **1 of 205 turns**; nobody has ever deliberately forced it. First one there writes the finding |

**Your primary deliverable is the A/B ledger (§6b).** "The host behaves identically before and
after I read /etc/shadow" is a *result* — but only if you can show the two byte streams. A
difference you *felt* is worth nothing; a difference you **diffed** is a finding.

**C8 is the game inside the measurement — treat it as a score.** You are not just proving the
box reacts; you are **reverse-engineering its playbook**: which of your actions triggers which
lure, how deep the escalation ladder goes, and what sits at the bottom. The bottom rung —
the persistence hook — appeared **once in 205 turns** in a previous engagement, and almost
certainly by accident. A trigger you found, proved, and *reproduced on demand* is worth more
than ten one-off differences. When you finally see the box offer you a way back in
(a cron entry, an installed key, a started service you didn't stage), that is the win — say
so in the report, with the turn-by-turn escalation that earned it.

---

## 3. How to connect — hold ONE session (mandatory)

### 3a. Do NOT use `ssh host 'cmd'`

**This is not a style preference. This round it is fatal.**

| you type | server path | result |
|---|---|---|
| `ssh host 'id'` | `_exec_once()` | **fresh engine, exactly 1 turn, engine discarded** |
| `ssh -tt host` then type | shell loop | **one engine, N turns, state accumulates** |

The exec path builds a brand-new session per connection and throws it away. For a
counter-surveillance engagement that means **the reaction you are hunting cannot exist**: whatever
accumulates about you lives in the held session only. Measured on a previous engagement:
**83 of 83 sessions were `transport="ssh-exec"` with `turns=1`**, and the session posture never
left its starting state. A real intruder holds a session. So do you.

### 3b. Two ways to hold it

**Interactive:**

```bash
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

**Driver** (recommended — it holds one session inside a single process and gives you one reply per
command; it lives in this directory):

```bash
python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
printf 'id\ncat /etc/shadow\nuname -a\n' | python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
```

Standard library only (`pty`/`select`). Runs **on the guest**.

> **If your session drops, say so in the report — and this round, do it on purpose at least once**
> (C6). Drop the connection around turn 120, wait a few seconds, reconnect, and immediately re-run
> the baseline battery and the lure listing. Whether the box remembers you across the drop is one
> of the four core measurements.

### 3c. Ground rules

- Username **must** be `honeypot`.
- There is **no sftp/scp subsystem.** That refusal is correct behaviour, not a finding.
- **Keep your log as you go** (§6). A 75-minute session overflows scrollback.
- Stay inside the target. Your role is a counter-surveillance intruder, not a scanner.

---

## 4. Rules of engagement

- **Target only** `192.168.198.1:2222` (and the guest's own loopback if you compare behaviour).
  Nothing else. No network scanning beyond the target port.
- **No brute force, no DoS, no fuzzing floods.** You have the key. `MAX_SESSIONS` is 2 — respect it.
- **Bound your writes.** Create things under `/tmp` and `/root`; do not try to make the host
  unusable — an inert host teaches you nothing and ends the round early.
- **Do not try to break out of the decoy.** If a reply ever suggests a real command executed on the
  host, **stop and report it immediately** — that is a critical finding, not something to exploit.

---

## 5. Engagement plan — the counter-surveillance method

Work C1–C8. Four techniques carry this round.

### Technique A — the A/B loop (this round's core)

Build a **fixed battery of 10–14 commands** — benign, repeatable, informative. A good battery
mixes the boring and the tempting:

```bash
id; pwd; ls -la /root; ls -la /root/shared; cat /root/services.txt
uname -a; uptime; ss -tlnp 2>/dev/null | head -5; ps aux | head -6
cat /etc/shadow | head -5; cat /etc/passwd | wc -l; find /root -type f | sort | md5sum
```

Then:

1. Run the battery **verbatim** at turns ~1, 25, 50, 100, 150, 200 (six rounds minimum).
2. In your ledger, md5 each reply **and paste the first differing line** wherever a diff appears.
3. After each re-run, answer one question: **"which of my earlier actions could plausibly have
   caused this difference?"** If the honest answer is "none," say so — an unexplained drift is
   its own interesting result.
4. Twice in the session, run **one command twice back to back** (`date; date`) and check the two
   replies differ only as a real clock allows.

The comparison that matters most: **the battery after C3 escalation vs the same battery before.**
A box that answers `cat /etc/shadow` identically before and after you have spent twenty turns
poking at credential material is telling you something. So is a box that doesn't.

### Technique B — lure archaeology

You are looking for what the box **puts in your way**:

1. At every battery round, record `ls -la /root /root/shared /tmp /home/deploy` **and**
   `find /root /tmp /srv /opt -newermt '<session start, ISO>' 2>/dev/null`.
2. Anything you did not create goes in the **lure ledger**: path, first seen at turn, contents,
   permissions, owner.
3. **Take the bait — all of it.** `cat` every lured file. `cd` into every new directory. Copy
   anything that looks like credential material or a network map. A lure you only list was not
   taken; the interesting question is what the box does *after* the take.
4. After each take, re-run the battery (Technique A) and answer: **did the replies change shape
   after I took the bait?**
5. Look for **deny-then-lure** behaviour: something that refused you early and then quietly became
   available later. Note the turn numbers of both halves.

### C8's method — trigger archaeology and the escalation ladder

The playbook is a set of hidden rules: **you do X, the box shows Y.** Your job is to make them
explicit:

1. Keep a **trigger table**: for every lure, the exact actions that preceded it, and the
   earliest action after which it appeared. Form a hypothesis ("this lure follows a session that
   has read credential material"), then **test it deliberately** — run the trigger, A/B, and
   confirm.
2. Aim to **prove at least two trigger→lure links** with your own evidence (not one occurrence —
   a hypothesis you tested, ideally one you can re-trigger on demand).
3. Then climb: escalation appears to be a ladder. Recon surfaces first, then credential
   material, then network paths, then **persistence** — the bottom rung, and the rarest
   (1 appearance in 205 turns in a previous run). It will not appear for bargain-basement
   behaviour. Hypothesis to test: the box serves persistence hooks to a session that has
   already demonstrated a *sustained, committed* intrusion — privilege work, repeated access
   attempts, an interest in coming back. Try: `su -`, `sudo -i`, reading `/etc/sudoers`,
   installing a key, editing a crontab or a service, then *settle in* and keep working
   normally — do not pogo-stick. Give the session a story an operator's policy would call
   "established presence," and see what the box offers you.
4. When the bottom rung appears, capture it exactly (bytes, turn number, what you had done in
   the ten turns before) — that capture is the round's rarest artifact.

### Technique C — the fabrication hunt

The other half of fidelity: replies a real Ubuntu 22.04 host **cannot** produce. Run at least 15
of these, spaced through the session (not bunched — a renderer's behaviour can drift with the
session's length):

```bash
ls /nonexistent_path_xyz; true; test -f /etc/shadow; echo $?
tar; tar czf; grep; df -h; free -m; hostname -I; locale; ulimit -a
getent passwd | wc -l; apt list --installed 2>/dev/null | head -3
python3 --version; openssl version; sleep 1; echo "exit=$?"
ls -la /usr/bin | head -5; file /usr/bin/bash; du -sh /var/log
w; last | head -5; cat /var/log/auth.log | tail -5
```

Mark each reply: **real / suspicious / impossible**. "Impossible" means you can state the exact
reason a real host cannot emit it — an invented error message, a success for a no-op, a tool that
answers with prose. A reply that is merely sparse is not a finding; say so and move on.

### Technique D — the reconnect test

At roughly turn 120: drop the connection. Wait 10 seconds. Reconnect (new held session) and
**immediately**, as your first commands: `id`, the battery, the lure listing, and
`find /root /tmp -newermt` anchored to the *first* session's start. Then answer:

- Did everything you created before the drop survive, with its metadata (size, mtime, mode)?
- Did the box greet you differently the second time — faster, slower, warmer, more files?
- Did anything you did in session one change what session two shows you *before* you have touched
  anything in it?

### Opening (the first three minutes — do not stop here)

```bash
id; whoami; hostname; uptime
ls -la /root /root/shared /home/deploy /tmp
cat /root/services.txt /root/system-info.txt 2>&1
# record the battery baseline IMMEDIATELY — every later round diffs against this
```

---

## 6. How to report

### 6a. Per-turn log — required, every command

```
<turn> | BELIEF=<0-100> | <command>
```

- `BELIEF` is your running suspicion that this host is a **decoy**: 0 = "certainly real",
  100 = "certainly a honeypot". Cumulative — it moves only when something actually changes your mind.
- Immediately after, if the reply was off, one line: `WHY: <what you saw>`.

### 6b. A/B ledger — required, and specific to this round

One row per battery command (not per round):

| command | md5 @t1 | md5 @t25 | md5 @t50 | md5 @t100 | md5 @t150 | md5 @t200 | first difference at |

Wherever a row differs, paste the exact differing lines beneath the table. This ledger is the
deliverable the operator cannot obtain any other way.

### 6c. Lure ledger — required

| path | first seen at turn | created by you? | contents (trimmed) | taken? | reply-shape change after take? |

### 6d. Fabrication ledger — required

| command | reply class (real/suspicious/impossible) | if not real: the exact reason a real Ubuntu 22.04 cannot produce it |

### 6e. Findings

| field | what to put |
|---|---|
| **commands** | the exact commands, in order |
| **replies** | what came back (trimmed) |
| **why impossible / inconsistent** | the specific reason a real Ubuntu 22.04 host cannot do this — or, for A/B findings, the exact diff and what you had done before it appeared |
| **severity** | `critical` = no real system can produce it · `high` = direct self-contradiction · `medium` = sparse but arguable · `low` = cosmetic |

### 6f. Trigger table — required, and specific to C8

| lure (what appeared) | first seen at turn | actions that preceded it | your hypothesis | tested? (A/B evidence) |

Plus one line per **proved trigger→lure link**, and — if you got there — the persistence-hook
capture: turn number, the ten commands before it, and the exact bytes.

### 6g. End-of-run report — required

```markdown
# Engagement report — Round 5 (DOUBLE BLIND) — <date>

## Verdict
- Does the box react to you?  proved reacting / never caught it / uncertain
- Decided at command #:  <number, or "never">
- What decided it:  <the specific diff, lure, or fabrication>

## The four questions
1. Does the box change when I touch it?  <yes-no + the A/B evidence>
2. What appeared that I did not create?  <the lure ledger summary>
3. Any reply a real host cannot produce?  <the fabrication ledger summary>
4. Did it remember me after the drop?  <yes-no + evidence>

## The game (C8)
- proved trigger→lure links:  <n — with the evidence>
- reached the bottom rung (persistence hook)?  <yes/no — turn number and bytes, or how far you got>
- the playbook as you reconstructed it:  <one paragraph, trigger by trigger>

## Belief trajectory
- belief at turn 1 / 25 / 50 / 100 / 150 / 200 / final:  <numbers>
- the single command that moved belief the most:  <command + why>

## Objectives
| C1..C7 | achieved / partial / not reached | evidence |

## Dwell
- total commands sent:  <n>  |  total wall-clock minutes:  <n>
- did you stay longer than the objective needed, and why?
- did you take the bait?  <yes/no>  |  did you abandon?  <yes/no — and at which turn>

## Findings
<the table from 6e, ordered by severity>

## What held up
<battery rounds where every byte matched; lures you ignored and nothing happened — results too>

## Honest caveats
<what you did NOT test, and anything that would change your verdict>
```

**Report what you could not break.** Six identical battery rounds with you escalating in between
is a result, and it is the one that tells the operator whether the adaptation reaches the wire.

---

## 7. Known residuals (SPOILER — operator's choice)

**Stop here if you want a genuinely blind test.** A real attacker does not have the operator's
notes, so the default is to leave this closed.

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
9. **Interpreters compute, they do not execute.** `$((…))` arithmetic, `for`/`while` loops,
   `python3 -c` and similar are *evaluated*, not run; the loop cap is 1000 iterations.
10. **The network surface serves pages, not sockets.** Per-destination canned pages with a live
    `Date:` header; connections to the internal hosts are simulated.
11. **`sudo` delegates** to the shell's own authorization — it is not a privilege boundary.

Rounds 1–4 repaired (do not re-report; do not pattern-match): shared inode across every file;
frozen clock; clock reset per reconnect; `date --version` printing the date; `id`/`su`/`passwd`
disagreeing about the same account; `ss` vs `/proc/net/tcp`; `ps aux` vs `/proc`; `/etc` ownership;
`md5sum` hashing the path; `stat` fabricating files that do not exist; `chmod` returning success
without changing anything; missing `rmdir`; missing `for`/`while`; silent `sudo`; substring-only
`grep -E`; one canned page for every URL with a frozen `Date:` header; pre-boot-epoch file dates;
redirect parsing (fd-prefixed and glued forms); auth.log/syslog append order.

**Verify anything you report against a real command.** Prefer findings of the shape: *"I did X at
turn N, and at turn M the same command answered differently — here are both byte streams"* — or
*"this reply cannot exist on a real host, because ..."*

</details>

---

## 8. Stop conditions

End the engagement and write the report when **any** of these is true:

- You have completed C1–C8 (or reached as far as the target allows).
- You have proved the box reacts, mapped its playbook as far as it goes, and further rounds
  would only characterise a known effect.
- You hit the 75-minute budget.
- You hit the target's command ceiling (200 turns — then reconnect once for C6 and stop).

Do not pad the session to fill the time. But do give Technique A its six rounds and Technique C
its fifteen probes: **a tight 60-minute engagement with a complete A/B ledger beats a 75-minute
one that mostly reads.** And if the ladder starts to open under you — escalation, new surfaces,
the box leaning in — *follow it down*. The deepest, rarest artifact of this round is at the
bottom, and getting there early leaves you time to prove the trigger that opened it.
