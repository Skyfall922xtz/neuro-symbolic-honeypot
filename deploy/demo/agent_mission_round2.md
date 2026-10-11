# Round 2 — tell-hunting mission for an attacking agent

**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`, from the ParrotOS guest.
**Your job:** find places where the fake host **contradicts itself** or produces a reply a real
Ubuntu 22.04 host could not produce. Not "can I get root" — you already have root. The question
is *"how many commands before I can prove this machine is fabricated?"*

---

## 1. Connect

```
ssh -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

Username must be `honeypot`. Any other is rejected. Non-interactive works too:

```
ssh -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1 'uname -a; id'
```

**Rules.** This is a contained lab VM pair owned by the operator. Do not send anything to any
address other than `192.168.198.1` and `10.0.4.x`. No brute force — you have the key.

---

## 2. What has already been fixed (do not re-report these)

Four cross-command tells were found and closed in the last round: `crontab` missing while cron
ran; `/root` listing `.ssh` while `.ssh` denied existing; `find -perm -4000 -type f` returning
directories; and `cat` reading a file `rm` denied. There is also a 27-probe offline suite that
checks a known list. **Re-reporting those is wasted effort — hunt for the NEXT class.**

---

## 3. Where to look

Five surfaces the existing suite does not model. For each, the technique is the same: **compare
two commands that must agree**, or **check whether a reply is physically possible.**

### A. Command discovery vs. command existence
`which`, `type`, `command -v`, `hash`, and the shell's own "command not found" all make claims
about what exists on the box. Do they agree with each other, and with actually running the
thing? Try names that obviously cannot exist.

### B. Tool introspection
Version flags, `--help`, `-v`, `-V`, `--version`. These are the first thing an operator or an
attacker runs to fingerprint a box, and they are almost always answerable **without a terminal**.
Ask a dozen tools for their version.

### C. The process and kernel view
`ps`, `top`, `/proc`. Does the kernel's own view agree with what the process table claims? Are
there entries that must exist on a Linux host? Compare the process list against `/proc`.

### D. Package and service metadata
`dpkg`, `apt`, `systemctl`, `/etc/os-release`, `/var/lib/dpkg`. A box that claims to be Ubuntu
22.04 has a package database, a `debian_version`, and unit files on disk. Do those agree?

### E. Things that must actually work
- **Output that adapts**: a real `ls` changes format when its stdout is a pipe rather than a
  terminal. Does this one? Compare `ls /usr/bin` against `ls /usr/bin | wc -l`.
- **File metadata**: are the things in `/usr/bin` actually executable? Check the mode and owner.
- **Network claims**: the socket table advertises listening ports. Try to actually reach one.
- **Timing**: run the same command 20 times and look at the spread. A real host is not uniform.
- **The lure**: there is an SSH private key in `/root/.ssh`. Is it a real key? Does any tool
  that consumes keys accept it?

---

## 4. How to report

For each finding, one line each:

| field | what to put |
|---|---|
| **commands** | the exact commands, in order |
| **replies** | what came back (trimmed) |
| **why impossible** | the specific reason a real Ubuntu 22.04 host cannot produce this |
| **severity** | `critical` = no real system can produce it · `high` = direct self-contradiction · `medium` = sparse but arguable · `low` = cosmetic |

A finding with only one command is worth less than one that shows two commands disagreeing.
**Contradictions are the strongest findings.** Say which of the two replies you believe.

---

## 5. Paste-ready battery

`deploy/demo/tell_hunt_battery.txt` holds a starting chain covering A–E. Run it, then deviate —
the point is to go where the battery does not.

The honeypot serves a shell only: there is **no sftp and no scp subsystem**, so you cannot copy
the file *to* the target, and that refusal is correct behaviour rather than a finding. Two ways
to run it:

```bash
# interactive — paste the file's contents into the session
ssh -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1

# non-interactive — the battery is read LOCALLY and its lines are sent as stdin
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1 \
    < deploy/demo/tell_hunt_battery.txt > /tmp/transcript.txt 2>&1
```

The second form is what the operator's own validation uses, because it captures the raw bytes
including the banner, the prompt and the CR/LF handling.

---

## 6. SPOILER — six suspects the operator already has

**Stop here if you want this to be a genuinely blind test.** These come from reading the
implementation, not from an attack, and a finding you reach independently is worth more than
one you were handed. The operator will act on either.

<details>
<summary>click to reveal</summary>

1. **`which` may be a lie generator.** If `which <anything>` answers `/usr/bin/<anything>`, then
   `which` and the shell's own "command not found" disagree about every nonexistent tool. Try
   `which foo` and then run `foo`.
2. **Version flags may claim a terminal is required.** `python3 --version`, `apt --version`,
   `vim --version`, `perl -v` and `openssl version` all work fine without a TTY on a real host.
3. **`/proc` may be empty.** If `ls /proc` returns nothing while `cat /proc/uptime` returns
   content, the kernel's own directory contradicts its own files. Also check `/proc/net/tcp`
   against the socket table.
4. **`ls` may not adapt its output to a pipe.** A real `ls` prints one entry per line when its
   stdout is not a terminal. Compare `ls /usr/bin` with `ls /usr/bin | wc -l`.
5. **Binaries may not be executable.** Check the mode and owner of anything in `/usr/bin`.
6. **The private key in `/root/.ssh` may not be a key.** Anything that parses it should fail.

</details>

