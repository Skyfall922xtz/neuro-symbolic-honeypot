# Task 4.19 — Timing as a fingerprinting channel

**Status:** measured. Gate `scripts/67_verify_task_4_19.py`. The mitigation is deliberately
**not** implemented; §4 says why.

---

## 1. The gap this closes

Tasks 4.13–4.18 closed every **semantic** tell — the replies a fabricated host produces. The
probe suite is now 29 command + 5 transport probes and both surfaces fire on **zero**.

Timing is a different channel, and it is the one the suite structurally cannot cover: **a probe
inspects a reply, and latency is not in the reply.**

A real host's latency is a function of work it actually does. A filesystem walk costs syscalls;
a 1 MB read costs I/O; a page-cache hit does not. A fabricated host does none of that, so it
answers `find / -name passwd` in the same time it answers `echo`.

## 2. What is measured

Three quantities, all **relative**, because absolute latency is a property of the machine the
measurement runs on and is therefore not comparable across deployments:

| quantity | definition | why it is the right shape |
|---|---|---|
| `disk_penalty_ms` | mean(disk-touching) − mean(memory-only) | a **difference**, so a constant transport cost common to both groups cancels instead of compressing a ratio toward 1 |
| `floor_ms` | fastest disk-touching command | a filesystem walk cannot be faster than the syscalls it issues, and a transport can only make a reply **slower**, never faster — so this one is transport-safe |
| `cv` | coefficient of variation of repeated identical commands | a real host's latency varies with the scheduler and the page cache; a deterministic responder does not |

Command groups:

```python
MEMORY_ONLY   = ("echo probe", "whoami", "pwd", "id")
DISK_TOUCHING = ("find / -name passwd", "du -sh /usr", "cat /usr/bin/bash", "grep -r root /etc")
```

## 3. Result

Measured on this machine, `repeats=7`, warmup discarded:

| responder | disk penalty (ms) | fastest disk cmd (ms) | CV | tells |
|---|---|---|---|---|
| VirtualHost (static, no inference) | **0.084** | **0.0076** | 0.164 | `no_disk_penalty`, `implausibly_fast_disk_command` |
| **CONTROL (pays for I/O)** | **19.630** | 20.1429 | 0.057 | *none* |
| live engine (adaptive, granular+KG) | **0.083** | 5.4934 | 0.060 | `no_disk_penalty` |

**Two findings, and they are different findings.**

1. **The static surface answers `find /` in 7.6 microseconds.** A `find /` walks the whole tree
   — hundreds of thousands of entries, tens of syscalls at minimum. This is not a subtle
   statistical signal; it is a physically impossible number, in the same class as the old
   `echo: command not found`.

2. **The adaptive engine's latency is unrelated to what the command implies.** Its floor is
   5.49 ms, which is plausible — but the *penalty* is 0.083 ms, i.e. `cat /usr/bin/bash` costs
   the same as `whoami`. The work the engine does is classification, and classification does
   not care how much I/O the command would have needed. Over a transport this is the honest
   shape of the problem: the ~5 ms of real work masks the floor, and only the penalty reveals
   that the cost is unrelated to the command.

## 4. Why the mitigation is not implemented

Two candidate fixes, both rejected for now:

- **Inject jitter.** Cheap, but it makes the surface *slower* without making it *right*. A
  uniformly jittered responder is still not doing I/O, so `disk_penalty_ms` stays near zero and
  the stronger of the two tells is untouched. It would also break the determinism the offline
  artifacts and gates depend on.
- **Model real I/O costs.** Correct, and it is a fidelity project of its own — it means
  modelling the I/O: tree sizes, cache behaviour, device latency.

Neither is a one-line change, and this is exactly where the fidelity work should stop: the
finding is measured, its size is known, and the path to closing it is written down. Recorded as
a residual in `reports/task_4_18_pipeline_and_metadata.md` §6.

**The honest statement for the paper:** the semantic channel is closed (resistance 1.000 over
34 probes, live-validated); the **timing channel is open and measured**. An attacker with a
stopwatch can separate the static surface from a real host on the first filesystem walk, and
the adaptive surface on any disk-touching command.

## 5. The instrument is asserted in both directions

The control responder sleeps for the disk-touching commands, so it must show a **large** penalty
and **no** tells. Without that check, `no_disk_penalty` firing everywhere would be
indistinguishable from the metric being broken — the project's standing convention, and the
same reason Task 4.13's probe suite is asserted against a plausible host.

Two further guards:
- A responder that **raises** is recorded as an error and contributes no samples, never as an
  instant reply. Otherwise a honeypot that crashes would look undetectable.
- `disk_work_evident` is **False for both a fabricated responder and an ambiguous one**, because
  a constant transport delay compresses the penalty. The flag is carried in the artifact and the
  report says the number is a *lower bound*, so it cannot be over-read in either direction.

## 6. Artifacts

| file | what |
|---|---|
| `src/gnsr/eval/timing.py` | `time_command`, `measure`, `TimingReport`, `summarize` |
| `scripts/57_deception_study.py` | section 4 of the generated report; `timing` block in `deception.json` |
| `scripts/67_verify_task_4_19.py` | this gate |
| `tests/test_timing.py` | 11 tests, including the control |

Suite: **640 tests** (was 629).
