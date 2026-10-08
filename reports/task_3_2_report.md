# Task 3.2 — SLM Reasoner (interface, stub, llama-server client)

Generated: 2026-10-08T17:31:54.496895+00:00
Demo command: `sudo -l`

## Division of labour

From the project scope: the **granular layer** supplies uncertainty (candidate TTPs with
membership degrees), the **knowledge graph** supplies symbolic constraints, and the **SLM**
interprets the observation and ranks the candidates. This task builds the SLM slot.

## Interface

`Reasoner` (abstract) with two implementations:

| implementation | model needed | purpose |
|---|---|---|
| `StubReasoner` | no | deterministic ranking from granular membership degrees; lets the whole pipeline and the Phase 4 ablation run without the SLM |
| `LlamaServerReasoner` | yes | OpenAI-compatible client for a **running** llama-server |

**The client never launches the server.** `is_available()` performs a read-only probe of
`/health` or `/v1/models`, and `get_reasoner("auto")` falls back to the stub when nothing is
listening. Server status during this run: **not running** at
`http://127.0.0.1:8080`.

## Model configuration honoured

| setting | value | why |
|---|---|---|
| endpoint | `http://127.0.0.1:8080` | `scripts/slm/start_bonsai.sh` |
| model | Ternary-Bonsai-2-27B-PTQ1_0 | user-supplied GGUF |
| `max_tokens` | 16384 | the model reasons before answering and reasoning counts against the output budget — a small budget yields EMPTY replies |
| `reasoning_effort` | `medium` | keeps thinking short |

## Observation → condition attributes (live, no label)

| attribute | value |
|---|---|
| `binary_family` | `execution` |
| `platform_group` | `unix` |
| `executor` | `sh` |
| `elevation_required` | `False` |
| `has_network` | `False` |
| `has_pipe_or_redirect` | `False` |
| `has_path` | `False` |
| `command_length_bucket` | `short` |
| `arg_count_bucket` | `1-2` |

## Candidates from the granular layer (1)

| technique | name |
|---|---|
| T1690 | Prevent Command History Logging |

## StubReasoner ranking

| technique | confidence | name | source |
|---|---|---|---|
| T1690 | 0.0 | Prevent Command History Logging | stub |

## Robustness guarantees enforced in code

- **Invented technique ids are rejected.** The model may only rank ids supplied to it; a
  hallucinated `T9999` is dropped.
- **Omitted candidates are appended, never dropped.** Every candidate comes back with a
  confidence, so the symbolic layer always sees the full set.
- **Confidence is clamped** to [0, 1].
- **Unparseable replies degrade gracefully** — the candidate list is returned with zero
  confidence rather than raising.
- **Fraction memberships are parsed** (`"3/4"` → 0.75), because the granular layer carries
  exact `Fraction`s that are serialised as strings.

## Note for Task 3.3

Exact indiscernibility lookup is brittle: a live command whose attribute vector was never
seen in the Atomic Red Team corpus matches no granule and yields zero candidates. Task 3.3
must use **nearest-granule / fuzzy matching** rather than exact vector equality.
