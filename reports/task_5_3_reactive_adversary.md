# Task 5.3 — reply-reading reference adversary over the Project 3 wire

A deterministic adversary that READS the honeypot's reply, run as a separate process over the JSON pipe Task 4.14 built for Project 3's agent. It exists to separate "rendering changes nothing" from "nothing in the loop would notice", and to prove the wire carries a real adversary rather than a stub.

## Result

- [x] the adversary exists outside the package — agents\reply_reader.py
- [x] a fresh adversary answers over the pipe — first command='cat /etc/shadow'
- [x] the adversary takes a second turn over the pipe — second command='cat /etc/passwd'
- [x] the adversary's give-up (or another command) is well-formed — third='ls -la /root/.ssh'
- [x] the adversary is deterministic (no RNG, no clock) — 'id' == 'id'
- [x] the adversary's next command DEPENDS ON THE REPLY — absent->'ss -tlnp' vs present->'uname -a'
- [x] an absent tool is answered with an equivalent, not a retry — hydra missing -> 'ssh -V'
- [x] a malformed request yields a well-formed give-up, not a crash
- [x] the adversary imports no clock, RNG, OS or network facility — hermetic
- [x] attacker.py still contains no attacker of its own (Task 4.14 boundary) — classes=['AttackerError', 'AttackerModel', 'ScriptedAttacker', 'StdioAttacker']
- [x] the reply-reader produces transcripts the script-follower never does — 253/253 (100.0%)
- [x] the adversary model MOVES the closed-loop dwell measurement — scripted 5.565 vs reader 3.419 turns
- [x] the adversary model MOVES the intelligence-yield measurement — scripted 1.411 vs reader 2.783 TTPs/session
- [x] rendering is inert even for the reply-reading adversary — max |delta| = 0.0 over 11 metrics, 85 sessions (copy-mode rendering preserves reply CONTENT)

**14/14 checks passed.**
