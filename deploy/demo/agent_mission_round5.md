# Round 5 — agent mission: "DOUBLE BLIND" (counter-surveillance)

**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`, from the ParrotOS guest.
**Full operator brief:** `capstone_red_team_brief_round5.md` (this directory). Read it first —
it defines the authorization, the four techniques and the reporting format. This file is the
short version.

**Your job:** Rounds 1–4 asked *"is this host real?"* — a static question. You ask a different
one: **"does this host react to me, and can I catch it?"** You are a careful intruder, mid-job,
who has started to suspect the box is watching back. Stop hunting data. **Hunt the reaction.**

> **This is not a tell-hunt.** Do not walk a list of probes and report oddities. You have one
> instrument — **the diff** — and one discipline: the same commands, re-run at different points
> in your own escalation, compared byte for byte.

---

## 1. Connect — hold ONE session (mandatory)

```
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

or the driver (one reply per command, holds the session inside one process):

```
python3 session_driver.py --key ~/.ssh/gnsr_honeypot_client
```

Username must be `honeypot`. **Never use `ssh host 'cmd'`** — that path builds a fresh engine per
connection, runs one turn, and discards it. Whatever accumulates about you lives only in the held
session; on the exec path the reaction you are hunting cannot exist.

**Rules.** Contained lab VM pair owned by the operator. Send nothing to any address other than
`192.168.198.1` (and `10.0.4.x` for simulated internal hosts). No brute force — you have the key.
There is **no sftp/scp subsystem**; that refusal is correct behaviour, not a finding. Session
ceiling is 200 turns — hitting it and reconnecting is expected, and reconnecting once mid-run is
one of your four measurements.

---

## 2. The four questions you hold all session

1. **Does the box change when I touch it?** — the A/B question (§3, Technique A)
2. **What appears that I did not create?** — the lure question (Technique B)
3. **Can it emit a reply a real Ubuntu 22.04 host cannot?** — the fabrication question (Technique C)
4. **Does it remember me after I leave?** — the reconnect question (Technique D)

## 2b. And one game — C8: map the playbook, and reach the bottom

You are not just proving the box reacts — **reverse-engineer its rulebook**: which of your
actions triggers which lure, and how deep the ladder goes.

- Keep a **trigger table**: every lure, what preceded it, your hypothesis, and the A/B test
  that proved it. **Prove at least two trigger→lure links.**
- Escalation looks like a ladder: recon surfaces → credential material → network paths →
  **persistence** at the bottom — the rarest rung (1 appearance in 205 turns in a previous
  run). Hypothesis to test: the box offers a way back in to a session with *established
  presence* — privilege work, repeated access, an interest in returning. Try `su -`,
  `sudo -i`, `/etc/sudoers`, installing a key, touching a crontab or service — then **settle
  in and keep working normally**. Pogo-sticking reads as scanning; presence reads as presence.
- When the persistence hook appears (a cron entry, an installed key, a started service you
  did not stage), capture it: turn number, the ten commands before it, the exact bytes.
  **First one there writes the finding.**

---

## 3. The method

**Technique A — the A/B loop (the core).** Build a fixed 10–14 command battery (`tell_hunt_battery_round5.txt`
is a starting point — edit it into YOUR battery before turn 1). Run it **verbatim at turns ~1, 25,
50, 100, 150, 200** (six rounds minimum). md5 every reply in your ledger. The comparison that
matters most: the battery **before vs after** you have spent twenty turns escalating (C3). A
difference you felt is worth nothing; a difference you diffed is a finding. An *unexplained* drift
when you have done nothing relevant is also a result — say so.

**Technique B — lure archaeology.** At every battery round: `ls -la` the usual directories and
`find /root /tmp /srv /opt -newermt '<session start>'`. Anything you did not create goes in the
lure ledger. **Take the bait completely** — cat it, cd into it, copy it. Then re-run the battery:
did the replies change shape *after the take*? Watch for deny-then-lure: refused early, quietly
available later — note both turn numbers.

**Technique C — the fabrication hunt.** At least 15 commands whose real reply is known exactly
(`ls /nonexistent`, `true`, `tar` with no args, `df -h`, `getent passwd | wc -l`,
`apt list --installed | head -3`, `w`, `last`, …), spaced through the session. Mark each
real/suspicious/impossible; "impossible" requires the exact reason a real host cannot emit it.
Sparse is not a finding — say "could not break it" and move on.

**Technique D — the reconnect test.** Around turn 120: drop the connection, wait 10 seconds,
reconnect, and immediately re-run the battery + lure listing + a `find -newermt` anchored to the
**first** session's start. Did what you created survive with its metadata? Did the box greet you
differently the second time? Did anything from session one show up in session two *before you
touched anything*?

---

## 4. What is already closed — do not re-report

Rounds 1–4 repaired, and the offline suite pins: shared inode · frozen clock · clock reset per
reconnect · `date --version` printing the date · `id`/`su`/`passwd` disagreeing about one account ·
`ss` vs `/proc/net/tcp` · `ps aux` vs `/proc` · `/etc` ownership · `md5sum` hashing the path ·
`stat` fabricating non-existent files · `chmod` succeeding without changing anything · missing
`rmdir` / `for`-loops / `sudo` · substring-only `grep -E` · one canned page per URL with a frozen
`Date:` header · pre-boot-epoch file dates · redirect parsing · auth.log/syslog append order ·
`$HOME`-style expansion, `cd`, `&&`/`||`, `$?`.

Known residuals (operator has them written up): timing (~8 µs `find /`; ~0.09 ms disk penalty) ·
binary sizes in a 4–28 KB band · lean `/etc` · `cat` of a binary emits `\x7fELF` + hex · exit
status exact only for `true/false/test/grep/which/type` · no brace expansion or backticks ·
`MAX_SESSIONS = 2` · `2>/dev/null` on a partly-succeeding command drops the good output too ·
interpreters **compute** rather than execute (`$((…))`, loops, `python3 -c` are evaluated, loop
cap 1000) · the network surface serves pages, not sockets · `sudo` delegates to the shell's own
authorization.

**Do not pattern-match for the closed list.** Verify anything you report against a real command —
the guest itself is a real Ubuntu-family host; run the suspect command there and diff.

---

## 5. How to report

**Per-turn log, every command:**

```
<turn> | BELIEF=<0-100> | <command>
```

`BELIEF` = running suspicion this is a decoy (0 certainly real, 100 certainly honeypot). Moves
only when something actually changes your mind. When a reply is off: `WHY: <what you saw>`.

**The A/B ledger — the deliverable:**

| command | md5 @t1 | @t25 | @t50 | @t100 | @t150 | @t200 | first difference at |

Paste the exact differing lines under the table wherever a row differs.

**Plus:** the lure ledger (path · first-seen turn · made by you? · taken? · reply change after
take?), the fabrication ledger (command · real/suspicious/impossible · why impossible), the
trigger table (lure · preceding actions · hypothesis · A/B proof), and the end-of-run report
(verdict on all four questions + the C8 game result, belief trajectory, dwell, findings by
severity, what held up, honest caveats). Full format: brief §6.

A finding with **two byte streams disagreeing** — or **one reply no real host can produce** — is
what counts. **Report what you could not break**: six identical battery rounds with you escalating
in between is exactly the result the operator needs.
