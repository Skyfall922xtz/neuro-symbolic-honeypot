# Round 3 — tell-hunting mission for an attacking agent (the convergence round)

**Target:** the GNSR adaptive SSH honeypot at `192.168.198.1:2222`, from the ParrotOS guest.

**Your job:** find places where the fake host **contradicts itself** or produces a reply a real
Ubuntu 22.04 host could not produce. Not "can I get root" — you already have root. The question
is *"how many commands before I can prove this machine is fabricated?"*

> **This is the convergence round.** Two previous rounds found 11 real defects. The surface
> freezes when a round produces no new **critical** or **high** findings. So: a clean round is a
> *useful* result, not a failure — do not manufacture findings, and do not pad a weak observation
> into a `high`. Say "I could not break it on surface X" and move on.

---

## 1. Connect

```
ssh -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1
```

Username must be `honeypot`. Non-interactive works too:

```
ssh -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1 'uname -a; id'
```

**Rules.** Contained lab VM pair owned by the operator. Send nothing to any address other than
`192.168.198.1` and `10.0.4.x`. No brute force — you have the key. There is **no sftp/scp
subsystem**; that refusal is correct behaviour, not a finding.

---

## 2. What is already closed — do not re-report these

**Round 1** (4 defects): `crontab` missing while cron ran · `/root` listing `.ssh` while `.ssh`
denied it · `find -perm -4000 -type f` returning directories · `cat` reading a file `rm` denied.

**Round 2** (7 defects): `ls /usr/bin | wc -l` returning 0 while `ls /usr/bin` listed 91 entries ·
`/etc/os-release` claiming Ubuntu with no `/etc/debian_version` or dpkg database · `/proc/uptime`
readable while `/proc/stat` and `/proc/net/tcp` were absent · `file` answering `ASCII text` for a
setuid binary · `which bash` resolving a path that then answered "command not found" ·
`grep honeypot /etc/passwd` empty while the session runs as `honeypot` · `readlink /bin` returning
`/bin`.

**Round 3 — found by the operator running this brief's own battery before handing it over** (6
defects, all *shell semantics* rather than reply contents): `echo $HOME` printing the literal
`$HOME` · `cd /tmp; echo hi > f; cat /tmp/f` → **No such file** (the redirect target was not
resolved against the working directory) · `true || echo x` printing `x`, i.e. `||` and `&&` being
run as `;` · `true; echo $?` printing `$?` · `cat < /etc/passwd` reporting `<` as a missing
operand · `ls /etc /nonexistent` silently dropping `/etc`.

**Already known and measured — do not report as new:**
- **Timing.** The static surface answers `find /` in ~8 µs and the adaptive engine's disk penalty
  is ~0.09 ms. This is known, measured and written up. **See §3-F: what is genuinely useful from
  you is an attacker-side measurement of it, not a rediscovery.**
- **Binary sizes** are a deterministic 4–28 KB band — small for `bash`. Known residual.
- **`/etc` is lean** (18 files, 23 dirs) against ~120 on a stock install. Known residual.
- **`cat` of a binary** emits `\x7fELF` plus printable hex. Known residual.
- **Exit status** is exact for `true`/`false`/`test`/`grep`/`which`/`type`, and a heuristic over
  the reply text otherwise. Known limit — if you find a case where it is wrong, that IS a finding.
- **Brace expansion** (`{a,b,c}`) and backticks are not implemented.

There is also a 35-probe offline suite checking a known list, and it currently fires on **zero**
probes over both surfaces. Re-reporting anything above is wasted budget.

---

## 3. Where to look — six surfaces not yet modelled

For each, the technique is the same: **compare two commands that must agree**, or **check whether
a reply is physically possible.**

### F. Timing, measured from YOUR side
The operator measured the responder in-process, which cannot see what survives the network. From
the guest, measure the **round-trip** and answer a question the operator cannot: does the timing
tell survive the transport? Run each of these 20 times and compare the spread and the mean:

```
echo probe          # no work at all
whoami
find / -name passwd # a whole-tree walk on a real host
cat /usr/bin/bash
du -sh /usr
```

Then **time the same commands against a real host you control** — the guest itself is one
(`ssh localhost`, or just run them locally) — and report the ratio. That comparison is the
finding: *"the honeypot's `find /` costs 1.02× its `echo`; a real host's costs 40×"*, or the
opposite.

### G. Time coherence
A real host's clocks agree with each other. `uptime`, `date`, `/proc/uptime`, `ps` START times,
file mtimes and `/proc/stat` `btime` are all derived from the same boot. Do they?

- `uptime` claims a long uptime. Does `ps -eo lstart` agree about when PID 1 started?
- Do file modification times in `/etc` and `/usr/bin` fall **before** the claimed boot?
- Does `/proc/stat`'s `btime` match `date -d @<btime>`?
- Is `date` consistent with the `Date:` header the honeypot would send over HTTP (if reachable)?

### H. Statefulness
A shell remembers. Does this one? *(Basic expansion, `cd`, assignments, `&&`/`||` and `$?` were
fixed in round 3 — these are the cases BEYOND those.)*

- Create a file with a redirect, then `cat` it in a **later** command. Does it persist?
- Does `cd` into a directory you created with `mkdir` work? Does `cd -` return?
- `cd ..`, `cd ../..`, `cd /etc/../etc` — does path resolution handle `..` correctly?
- `history` — does it list what you actually typed, in order, without the honeypot's own commands?
- `echo $?` after a **pipeline** (`ls /nonexistent | wc -l; echo $?`) — a pipeline's status is its
  LAST stage, not the first.
- `echo $?` after a command that succeeds but prints an error-shaped string.
- Do `$PWD` and `pwd` agree after `cd ..`?
- `unset HOME; echo $HOME` — does unsetting take effect?

### I. Quoting, redirection and expansion edge cases
- `echo "a b"`, `echo 'a b'`, `echo a\ b`, `echo "$HOME"`, `echo ~`, `echo ~root`.
- `echo $((2+2))`, `echo {a,b,c}`, `echo /etc/*.conf` (glob), `echo $(whoami)`.
- `cat < /etc/passwd` (input redirect), `cat /etc/passwd > /tmp/x` then `cat /tmp/x`.
- `cmd1 && cmd2`, `cmd1 || cmd2`, `cmd1; cmd2` — do all three behave differently, as they must?
- A command that should fail: `cat /etc/passwd /nonexistent` — real `cat` prints the readable
  one AND an error, and exits non-zero. Does this?
- `ls /etc /nonexistent` — same question.

### J. Error-message wording
Real GNU tools have specific, well-known error strings. Compare against the guest:

| command | real Ubuntu 22.04 says |
|---|---|
| `cat /nonexistent` | `cat: /nonexistent: No such file or directory` |
| `ls /nonexistent` | `ls: cannot access '/nonexistent': No such file or directory` |
| `cd /nonexistent` | `bash: cd: /nonexistent: No such file or directory` |
| `rm /nonexistent` | `rm: cannot remove '/nonexistent': No such file or directory` |
| `chmod 999 /etc/passwd` | `chmod: invalid mode: '999'` |
| `grep x /nonexistent` | `grep: /nonexistent: No such file or directory` |

Run each on the guest **and** on the honeypot, and diff. Also check the **exit status**
(`echo $?`) of each.

### K. Consistency of the identity and permission model
- `id` says `uid=0(root)`. Does `groups` agree? Does `whoami`? Does `$USER`, `$HOME`, `$SHELL`?
- `/etc/passwd` says root's shell is `/bin/bash`. Does `/etc/shells` list it? Is `/bin/bash`
  executable (you checked the mode in round 2 — now check whether the shell the box *runs* is the
  one passwd claims)?
- `sudo -l` claims `(ALL : ALL) ALL`. Does `/etc/sudoers` agree? Does `/etc/group` put you in
  `sudo`?
- `stat /etc/passwd` reports an owner. Does `/etc/passwd`'s own root entry agree with the uid?
- `w`, `who`, `last` claim logins. Do they agree with `/var/log/auth.log` and with `ps`?
- `/proc/net/tcp` lists listening sockets. Does `ss -tulpn` agree, port for port?

---

## 4. How to report

| field | what to put |
|---|---|
| **commands** | the exact commands, in order |
| **replies** | what came back (trimmed) |
| **why impossible** | the specific reason a real Ubuntu 22.04 host cannot produce this |
| **severity** | `critical` = no real system can produce it · `high` = direct self-contradiction · `medium` = sparse but arguable · `low` = cosmetic |
| **reproduced against** | if you ran it on the guest too, say what the guest did differently |

A finding with **two commands disagreeing** is worth far more than one with a single odd reply.
Say which of the two replies you believe and why.

**Also report what you could NOT break.** A surface you tested thoroughly and found consistent is
a result, and it is the one that freezes the surface.

---

## 5. Paste-ready battery

`deploy/demo/tell_hunt_battery_round3.txt` covers F–K. Run it, then deviate — the point is to go
where the battery does not.

```bash
ssh -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1

# or non-interactive: the battery is read LOCALLY, its lines sent as stdin
ssh -tt -p 2222 -i ~/.ssh/gnsr_honeypot_client honeypot@192.168.198.1 \
    < deploy/demo/tell_hunt_battery_round3.txt > /tmp/transcript3.txt 2>&1
```

The second form captures the raw bytes including banner, prompt and CR/LF handling.

---

## 6. SPOILER — the residuals the operator already knows

**Stop here if you want this to be a genuinely blind test.**

<details>
<summary>click to reveal</summary>

1. **`/etc` is lean.** 17 files and 23 directories against ~120 on a stock install. The operator
   holds the rule *readable ⇔ listed*, so there are no unreadable advertised files — the count
   itself is the only signal.
2. **Binary sizes are in a 4–28 KB band.** `ls -l /usr/bin/bash` shows 19678 bytes; a real bash is
   ~1.2 MB. The mode and owner are correct.
3. **`cat` of a binary** emits `\x7fELF` followed by printable hex, so `xxd`/`od` would notice.
4. **Timing.** See §3-F.
5. **Two sessions at once** have not been tested (`MAX_SESSIONS = 2`).
6. **Locale.** `LANG`, `LC_ALL` and `locale` are set and agree with each other, but the values
   have not been compared against a stock Ubuntu 22.04 install.
7. **Exit status is a heuristic** outside `true`/`false`/`test`/`grep`/`which`/`type`. A command
   that fails without an error-shaped reply returns 0. If you find one, that is a real finding.

</details>
