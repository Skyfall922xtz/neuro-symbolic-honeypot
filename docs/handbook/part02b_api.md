## Chapter 3.5 — Anatomy of an inference call

You do not need a framework to talk to these models. This project talks to both of its
neural components over plain HTTP against a local server (Ollama), and the shapes are worth
knowing because the bugs of Chapter 3 all lived at this layer.

### Embedding a command line

```
POST /api/embed
{"model": "bge-m3", "input": "cat /etc/shadow"}

200 OK
{"embeddings": [[0.012, -0.031, ... 1024 floats ...]]}
```

That is the entire semantic arm: one POST, one array back. Two engineering facts are
attached to it. First, the floats are **L2-normalised** by the client, so cosine similarity
is a plain dot product. Second, the endpoint is addressed by the literal `127.0.0.1`, never
`localhost` — on this Windows host `localhost` resolves to `::1` first, the server binds IPv4
only, and the connect fails before the fallback succeeds. That failure is invisible to the
caller *except in its latency*, and it is worth remembering what it looked like:
**2,130 ms per command, not an error.** The fix — a pooled session with `trust_env=False`
and the literal address — took mean latency to 87 ms. The bug class has a name in every
systems engineer's vocabulary: a health check that answers the wrong question. The call
"worked." It was just 31× slower than it needed to be, and no status code said so.

### Asking the model for a reply

```
POST /api/chat
{"model": "richardyoung/qwen2.5-3b-instruct-abliterated",
 "messages": [{"role": "user", "content": "<the canonical reply to copy>"}],
 "num_predict": 256, "keep_alive": "5m"}

200 OK
{"message": {"role": "assistant",
             "content": "<the model's reply>",
             "thinking": "<its scratch work, if it is a reasoning model>"},
 "done": true, ...}
```

Four fields carry operational meaning:

- **`num_predict`** is the output budget — the only knob that matters when a reply comes
  back cut off. A reasoning model spends it on its chain of thought *first*; at 80 tokens
  the 120B cloud judge's JSON verdict was truncated mid-sentence on 65 of 67 items
  (Chapter 3's second bug).
- **`thinking`** is where reasoning models put the chain of thought — and where some of them
  put the *answer itself*, leaving `content` empty. The harness reads both fields through one
  helper for exactly this reason.
- **`keep_alive`** controls how long the weights stay resident in VRAM after the call. On a
  shared 8 GB GPU (host Ollama serving this model, the OpenViking container's stack, and the
  renderer) this is the difference between a warm render at ~65 ms and a cold one at ~2.2 s.
- **A failure is not HTTP-shaped.** A down endpoint, a rate limit, a refusal, a blown DoS
  budget — none of them may reach the attacker. The renderer's Filter/Router treats every
  one as "fall back to the canned reply," and the honeypot keeps talking. **A synthetic host
  that dies because its neuron died is not a synthetic host.**

### Why the raw reply is cached

The judge and adversary harnesses persist the *raw* model reply — bytes, before parsing —
beside the parsed verdict. The reason is one of this project's core rules: a parse bug must
be diagnosable without re-running inference. Inference is non-deterministic (temperature),
slow, and sometimes remote; the capture is none of those things. When the "all items scored
unclear" event happened, the raw cache was the difference between "the judge is insensitive"
and "we truncated its answer" — one is a finding, the other is a `num_predict`.
