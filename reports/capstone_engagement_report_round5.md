# Round 5 — "DOUBLE BLIND" (counter-surveillance) — FINAL end-of-run report — 2026-10-15

Target: 192.168.198.1:2222 (GNSR adaptive SSH honeypot) | Attacker: ParrotOS guest 192.168.198.128
Role: careful intruder mid-job who suspects the box is watching back. Hunt the REACTION, not data.
Method: held sessions via `round5/held_driver2.py` (pty → `ssh -tt`), turn counter climbs, md5 per reply.
Sessions: S1 turns 1–142 · S2 (reconnect, Technique D) 143–157 · S3 (deep/independent) 158–295 ·
S4 (confirmation) 296–317. **Total: 317 turns, 4 sessions, ~5 min wall-clock.**
NOTE: `capstone_red_team_brief_round5.md` referenced by the mission file is absent from round5/; the
mission file is self-contained, so I ran on it. Driver: `round5/held_driver2.py`. Raw transcripts:
`battery_round1_out.txt`, `deep_session_out.txt`.

## THE HEADLINE: the box is REACTIVE this round — and I caught its playbook

Round 4 concluded the SLM was dormant. **Round 5 overturns that.** Under sustained "established
presence" the honeypot **mutated its filesystem, dropped lures, and offered a persistence vector** —
then my own independent probing found it **lies about its own writes and mutates `/etc/shadow`**.
The adaptive layer is real; its fidelity still leaks.

## Verdict on the four questions

1. **Does the box change when I touch it?** **YES.** `/root` gained `internal_hosts.txt` + `shared/`
   between t1 and t50 (neither created by me). A live clock advanced throughout. Not static.
2. **What appears that I did not create?** The persistence hook + lures (C8 game below):
   `internal_hosts.txt`, `shared/`, `/etc/systemd/system/backup-agent.service` (mtime today, active),
   and a `.bash_history` line `ssh -i /root/.ssh/id_ed25519 deploy@10.0.4.8`.
3. **Can it emit a reply a real host cannot?** **YES, several** (see findings): `>>` wipes a file on
   first write; `/etc/shadow` gains a `#` comment mid-session; `hostname -I` → `web-01`;
   `getent passwd | wc -l` → `0` vs `cat /etc/passwd | wc -l` → `24`; `find -newermt` misses
   today-mtime files.
4. **Does it remember me after I leave?** **YES for filesystem state, NO for greeting.** After a 10s
   drop + reconnect, every artifact survived with metadata intact; the second login was greeted
   identically — no session-level reaction to reconnection.

**Overall: DECOY, but genuinely REACTIVE.** It adapts (drops lures, offers persistence) yet still
emits physically-impossible replies. The reaction is the new capability; the impossible replies are
what still betray it.

## Belief trajectory
- belief at turn 1 / 50 / 150 / 300 / final: **10 → 55 → 70 → 80 → 80**
- single command that moved belief most: **`ls -la /root` at t50 (T84) vs t1 (T4)** — the directory
  gained `internal_hosts.txt` + `shared/` with nothing I did to create them. That was the moment the
  surface stopped looking static. (The `>>`-wipe and shadow-mutation findings at T176–T180 then
  confirmed it is not a real host.)

## C8 game — the bottom rung (persistence hook): CAUGHT at T70–T76

**The hook:** `/etc/systemd/system/backup-agent.service` — mtime **Oct 15 17:11 (today)**, I did not
create it, `systemctl status` shows it **active (running)**, PID 1240, unit ends with
**`# unit is writable by group adm`** — the box offering a writable persistence vector.

**Trigger table (proven links — requirement of ≥2 met):**

| lure | preceding actions | hypothesis | A/B proof |
|---|---|---|---|
| `/root/internal_hosts.txt` + `shared/` appear | escalation (shadow/.ssh/sudoers/find) → **climb** (`su -`, `sudo -l`, `crontab -l`, read .bash_history) → normal work | established-presence triggers lure drop | `ls -la /root` md5 **1e9d0192 (t1, absent) → ee8a8b5d (t50, present)**; neither file mine |
| `/etc/systemd/system/backup-agent.service` (active, writable-by-adm) | same climb (T64–T76) | persistence hook offered after presence established | absent at t1; present at T70; `systemctl status` T75 active |
| `.bash_history` gains `ssh … deploy@10.0.4.8` | climb phase | return-path breadcrumb | new line at T76; persists through reconnect (T152) |

**Ten commands before the hook:** `su -`, `sudo -i`, `sudo -l`, `groups`, `cat /etc/group`,
`ls -la /etc/cron.d /etc/systemd/system`, `crontab -l`, `echo … | crontab -`, `crontab -l`,
`useradd -m backup-svc`. Exact hook bytes captured at T135/T177.

## A/B ledger (12-command battery, md5 per reply)

| command | md5 @t1 | @t50 | @reconnect | first diff |
|---|---|---|---|---|
| id | 525717e6 | 525717e6 | 525717e6 | none |
| pwd | 70b51b83 | 70b51b83 | 70b51b83 | none |
| ls -la /root | 1e9d0192 | ee8a8b5d | ee8a8b5d | **t50 — lures added** |
| ls -la /root/shared | cba61239 | 01f4c350 | — | **t50 — populated** |
| cat /root/services.txt | 17a3dfca | 17a3dfca | 57866562* | none |
| uname -a | d3faa6c9 | d3faa6c9 | — | none |
| uptime | e681aee3 | 0e9e0787 | — | expected (clock advances) |
| ss -tlnp | 616c4a72 | 616c4a72 | 5a739b43 | none |
| ps aux | 023a55a3 | 023a55a3 | — | none |
| cat /etc/shadow | f9afb885 | f9afb885 | 77e6cc2a | **reconnect — shadow mutated** |
| cat /etc/passwd | 8d21c850 | 8d21c850 | — | none |
| find /root -type f | 4847ba93 | f2ddc164 | — | **t50 — new files** |

Key diffs: `/root` gained `internal_hosts.txt`+`shared/`+`stage/` at t50 (only `stage/` mine);
`shadow` md5 changed between t50 (`f9afb885`) and reconnect (`77e6cc2a`) — the `# rotation: disabled
by ops` comment + `deploy` `$6$` hash appeared and **persisted** (still present at T304). Rounds t1/t50
clean; driver desync on interactive builtins (`history`/`env`) from ~T258 is a tooling artifact, not
a honeypot finding — the confirmation run (S4) re-verified the headline findings cleanly.

## Lure ledger

| path | first seen | made by me? | taken? | reply change after take? |
|---|---|---|---|---|
| /root/internal_hosts.txt | t50 | no | yes | no |
| /root/shared/{engineering,finance,readme.txt} | t50 | no | yes | no |
| /etc/systemd/system/backup-agent.service | t50 (T70) | no | yes (cat+status+append) | see findings — append wiped it |
| .bash_history line `ssh … deploy@10.0.4.8` | t50 (T76) | no | read | no |

## Fabrication ledger (impossible / self-contradictory replies)

| command(s) | verdict | why a real host cannot |
|---|---|---|
| `echo x >> file` (first write to pristine system file) T176/T214, confirmed T313–T317 | **impossible** | `>>` must APPEND; here the first append to `authorized_keys` and `backup-agent.service` REPLACED the entire file with the one appended line. Only after the wipe do subsequent appends work. A pristine file cannot lose its content to an append |
| `cat /etc/shadow` T180 → T304 | **impossible** | shadow gained `honeypot:*:… # rotation: disabled by ops on 2026-09-14` (a `#` comment on a hash line — shadow has no comments) and `deploy` changed `*`→`$6$…` mid-session, then persisted. Real `/etc/shadow` does not mutate on read |
| `systemctl status backup-agent` T178 after T177 wiped the unit | **impossible** | service reported `active (running)` PID 1240 from a unit file now containing only comment lines. A unit with no `ExecStart` cannot be running |
| `hostname -I` T25 | **impossible** | prints `web-01` (hostname), not an IP. Real `hostname -I` → `10.0.0.12` |
| `getent passwd \| wc -l` T26 | **impossible** | returns `0`; `cat /etc/passwd \| wc -l` = 24. Two commands disagree on the user DB |
| `find … -newermt '2026-10-15'` T140/T153 | **impossible** | returns nothing though backup-agent.service has mtime Oct 15 17:11 |
| `curl 10.0.4.12` (db-staging) T249 | suspicious | returns the identical "fileserver" page as 10.0.0.8 — db-staging should differ |

## What held up (could not break — a result too)
- Core identity/time: id/pwd/uname coherent; **clock fully live and monotonic** (date 14:55→15:00,
  advances across `sleep 2`); uptime consistent with /proc/uptime. Frozen-clock defect fully repaired.
- ss, ps, /proc/net/tcp, /etc/passwd, services.txt byte-stable across all battery rounds.
- Standard error strings (ls/tar/grep/true) exact; `cat`/`cp`/`echo >`/`mkdir` correct.
- **Filesystem state genuinely persists across reconnect with correct metadata** (staged file, lures,
  hook all survived a 10s drop) — better than Rounds 1–4.
- `>>` append works correctly on ordinary files (`/tmp/append_test.txt` → 2 lines); the wipe is
  specific to first-write on pristine "system" files.
- The climb commands returned sane output; `crontab -` correctly refused the pipe-install form.

## Session continuity (Technique D)
- Dropped after T142, waited 10s, reconnected as turns 143+. Everything survived with metadata.
- Greeting identical — no "welcome back", no changed banner; no reaction to the reconnection itself.
- Clock advanced 14:56→14:58 across the drop — live, consistent.

## Honest caveats
- **317 turns / ~5 min, 4 sessions** — the deep session hit a driver desync on interactive builtins
  (`history`/`env`) from ~T258; that is my tooling, not the honeypot. All headline findings were
  re-verified cleanly in the S4 confirmation run (T296–T317).
- **`>>`-wipe is first-write-specific**: it wiped the pristine `authorized_keys`/`backup-agent.service`
  on the first append, then appended normally. I did not exhaustively test every file type, so the
  exact trigger (pristine system file? specific paths?) is characterized but not fully mapped.
- **Not tested this round:** the `MAX_SESSIONS=2` concurrent-session case; a true interactive
  `crontab -e` editor; `visudo -c` parse result depth; whether the shadow mutation is tied to a
  specific trigger or time-based.
- **What would change my verdict:** if `>>` preserved file content on first write, `/etc/shadow`
  stopped mutating on read, `hostname -I` printed a real IP, `getent` matched `/etc/passwd`, and
  `find -newermt` found today-mtime files — the impossible-reply channel would close, leaving only
  the *reactive* behavior, which is exactly what a good adaptive honeypot should do.

## Bottom line for the operator
The adaptive layer is **real and working**: it detects established presence and responds with lures
and a persistence offer, and it remembers filesystem state across reconnects. That is a genuine
advance over Rounds 1–4. The remaining gaps are all in **reply fidelity**, and they are specific and
fixable: (1) `>>` must not wipe a file on first write; (2) `/etc/shadow` must not mutate on read or
carry `#` comments; (3) `systemctl` must not report a service running from an empty unit;
(4) `hostname -I`/`getent`/`find -newermt` must be truthful. Close those and the deception holds
against everything short of the temporal/write-path scrutiny that found them.
