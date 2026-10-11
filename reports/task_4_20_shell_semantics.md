# Task 4.20 — Shell semantics: expansion, conditionals, redirection, exit status

**Status:** complete. Gate `scripts/68_verify_task_4_20.py`. Live-validated over the real SSH
transport.

**Source:** this round was found by the operator, not by an attacker — by running the round-3
brief's own battery against the surface before handing it over. That is worth stating: the
battery was written to point an agent at *statefulness, quoting and exit codes*, and pointing it
at the host found six defects immediately.

---

## 1. The finding

Every defect in this task is the same shape, and it is a different shape from Tasks 4.13–4.19.

Those were about **replies** being wrong — a file that should exist not existing, a tool
answering in another tool's voice. These are about the **shell** being wrong. A shell that does
not expand `$HOME` is not a shell with a fidelity gap; it is not a shell. And each one is
answerable in a single command:

```
echo $HOME        ->  $HOME          # nothing expanded it
true || echo x    ->  x              # `||` ran after a SUCCESS
cd /tmp; echo hi > f; cat /tmp/f  ->  No such file    # wrote nowhere
true; echo $?     ->  $?             # no command has a status
```

This is the same class as the original `echo: command not found` — a shell builtin that cannot
be missing — and it is why it ranks above any individual file's contents.

## 2. The six defects

| # | severity | evidence | root cause |
|---|---|---|---|
| 1 | **critical** | `echo $HOME` → `$HOME`; `echo $USER` → `$USER`; `echo ~` → `~`; `echo $(whoami)` → `$(whoami)` | no expansion pass existed at all |
| 2 | **critical** | `cd /tmp; echo hi > f` succeeded; `cat /tmp/f` → **No such file** | the redirect target was stored as the RAW token, not resolved against the cwd |
| 3 | **high** | `true \|\| echo x` printed `x`; `false && echo x` printed `x` | `_split_compound` returned bare segments, so `\|\|` and `&&` were indistinguishable from `;` |
| 4 | **high** | `true; echo $?` → `$?` | no exit status was tracked |
| 5 | medium | `cat < /etc/passwd` → `cat: <: No such file or directory`, then printed the file anyway | `<` was passed through as an ordinary operand |
| 6 | medium | `ls /etc /nonexistent` printed only the error and silently dropped `/etc` | `_list_dir` used `args[-1]`, so earlier operands were ignored |

Also missing: `groups`, `locale`, `/etc/shells`, `test`/`[`, `true`, `false`, `printenv`, `seq`.

## 3. What was implemented

**Expansion** (`_expand`), quote-aware, applied to each segment before parsing:

| form | example | result |
|---|---|---|
| `$VAR` / `${VAR}` | `echo $HOME` | `/root` |
| unset | `echo [$NOPE]` | `[]` |
| `~` / `~user` | `echo ~deploy` | `/home/deploy` |
| command substitution | `echo $(whoami)` | `root` |
| arithmetic | `echo $(((2+3)*4))` | `20` |
| globs | `echo /etc/*.conf` | `/etc/nsswitch.conf /etc/resolv.conf` |
| single quotes | `echo '$HOME'` | `$HOME` |

**Conditionals.** `_split_operators` now returns `(segment, operator)` pairs, and `_execute`
honours them: `&&` runs the next segment only when the last status was 0, `||` only when it was
non-zero. `;` always runs.

**Exit status.** Explicit where a tool's contract is well known (`true`, `false`, `test`, `[`,
`grep`, `which`, `type` — all of which are silent and carry the answer in the status), and
otherwise a **documented heuristic** over the reply text. That is a compromise and it is stated:
a shell where `echo $?` is always empty is a bigger tell than a shell whose status is
occasionally imprecise, and the cases an attacker actually branches on are the explicit ones.

**Redirection.** `>` and `>>` targets are resolved against the working directory. `<` is parsed
and feeds the first pipeline stage, with a real error when the file is absent.

**One source per fact.** `env`, `printenv`, `set` and expansion all read `self.env`, so
`echo $PATH` and `env | grep PATH` cannot disagree — the same rule the dpkg listing follows.
`/etc/shells` now lists `/bin/bash`, which `/etc/passwd` names as root's shell.

**Arithmetic is parsed, not evaluated.** A 25-line recursive-descent parser over `+ - * / %`
and parentheses. Deliberately **not** `eval`, even with a restricted character set and empty
builtins: this surface never executes anything, and `eval` on attacker-supplied text is exactly
the shape the safety posture exists to avoid. The gate asserts the absence of an `eval` call on
the **AST**, and asserts that `echo $((__import__('os')))` cannot reach the interpreter.

## 4. The instrument: 29 → 35 command probes

Six new probes in a **shell-semantics** family, each asserted twice — it must fire on the pre-fix
behaviour, and it must stay silent when the command is simply absent:

| probe | severity | requires |
|---|---|---|
| `variables_are_not_expanded` | critical | a literal `$HOME` AND a working `pwd` |
| `relative_redirect_lost` | critical | a successful write AND an unreadable path |
| `or_is_not_conditional` | high | the right side of `\|\|` running after a success |
| `and_is_not_conditional` | high | the right side of `&&` running after a failure |
| `exit_status_is_unavailable` | high | a literal `$?` |
| `input_redirect_is_unparsed` | medium | `<` reported as a missing operand |

Both responders fire on **zero of 40** (35 command + 5 transport). Live re-capture from the
guest covers 35/35.

**One predicate needed a correction its own control caught.** `relative_redirect_lost` initially
fired when the read-back said "command not found" — i.e. it flagged a responder whose `cd` was
simply unimplemented. The write half must have *succeeded* before the read is evidence, or the
probe measures command coverage rather than consistency. This is the same rule the Task 4.17
probes follow, applied to a new family.

## 5. Known limits

- The exit-status heuristic infers from reply text for everything except the explicit set. A
  command that fails without an error-shaped reply returns 0. Documented rather than hidden.
- `$((…))` supports `+ - * / %` and parentheses only. `<<`, `&`, `|` and variables inside the
  expression fall back to the literal, which is what bash prints for an invalid expression.
- Backticks (`` `cmd` ``) are not expanded; `$(cmd)` is.
- Brace expansion (`{a,b,c}`) is not implemented.

## 6. Artifacts

| file | what |
|---|---|
| `src/gnsr/honeypot/live_session.py` | `_expand`, `_split_operators`, `_arithmetic`, `_env_dump`, `_test`, `_seq`, exit status, redirect resolution, `<`, multi-operand `cat`/`ls` |
| `src/gnsr/eval/detectability.py` | 6 shell-semantics probes (35 command + 5 transport) |
| `scripts/68_verify_task_4_20.py` | this gate |
| `tests/test_shell_semantics.py` | 26 tests |

Suite: **666 tests** (was 640).
