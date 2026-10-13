# Part I — What the machine-learning half actually is

Four chapters, no mathematics beyond arithmetic and geometry. If you have ever implemented a
hash table, you already know enough to understand every idea here.

## Chapter 1 — Vectors, embeddings, and geometry as meaning

### Everything in machine learning is an array of numbers

Strip away the vocabulary and one fact remains: everything a learning system touches — a
word, a sentence, an image, a command line — is first converted into a **vector**: a fixed-length
list of numbers. The conversion is the whole game, because the numbers have to be chosen so
that *things that mean similar things get similar vectors.*

An **embedding** is exactly that conversion, produced by a small neural network that has read
an enormous amount of text and learned to place items in a space where distance means
something. This project uses `bge-m3`, a widely used embedding model that maps any text to a
list of **1024 numbers**. A technique's description in ATT&CK ("adversaries may dump
credentials to obtain account login and credential material...") becomes 1024 floats. A
command line (`cat /etc/shadow`) becomes 1024 floats, computed on demand.

The systems analogy is exact: **an embedding is a hash function whose collisions are
semantic.** A cryptographic hash maps similar inputs to uncorrelated outputs; an embedding
maps similar inputs to nearby points. Similarity between two embeddings is measured by
**cosine similarity** — the angle between the vectors — which is just a dot product of two
normalised vectors: something you have computed a thousand times. Cosine 1.0 means "pointing
the same way"; 0.5 means "half-related"; near 0 means "unrelated."

### What the semantic index is, concretely

At build time the project embeds all 697 active ATT&CK technique descriptions and stores the
resulting 1024-float matrix in a file (`technique_embeddings.npz`). At query time a command
line is embedded with the same model, and cosine similarity against all 697 rows is computed.
Top-1 accuracy of this retrieval on held-out data: **20.0%** — the correct technique is the
top hit one time in five, and it is in the top ten nine times out of ten. For a system with no
idea what `secretsdump.py` means except its letters, that is doing real work.

Two measured facts about this index are worth carrying through the whole book, because each
one killed an intuitive assumption:

- **Definition text beats procedure text.** An alternative index built from ATT&CK's 18,452
  *procedure* narratives (how real actors used each technique) made retrieval *worse*
  (top-1 20.0% → 19.0%). A procedure is narrative prose about a specific intrusion; a
  definition is a general description of the technique itself — and closer to what a command
  line asks. The procedure corpus is kept as text for other purposes, not as the retrieval
  path.
- **The index is a derived artifact, never maintained by hand.** It is regenerated from the
  pinned ATT&CK release by a script, and it is *not* committed to git (only small JSON/CSV
  evidence is). Anything that must track a growing set is generated from that set — the
  project's "derive, do not maintain" rule.

### The systems-flavoured failure modes

Embeddings fail in ways that matter to a systems programmer:

1. **They are blind to state and time.** The cosine of `date` against itself is 1.0 whether
   the clock moved or not. Semantics live in one turn; *everything this project does with
   session memory is therefore implemented elsewhere* — which is exactly why the honeypot's
   cleverest machinery (Chapter 10) is symbolic.
2. **The channel requires a network hop.** The embedding server (Ollama) runs on the same
   machine, and the first version of the code called it at `http://localhost:11434`. On
   Windows, `localhost` resolves to `::1` first, Ollama binds IPv4 only, and every call paid
   a failed connection attempt before falling through: **2,130 ms per command**. The same
   call to `http://127.0.0.1:11434` took **69 ms**. Mean latency went from 2,100 ms to 87 ms
   by pinning the literal address and reusing one connection pool. This is the class of bug
   every systems person has lived — and it is instructive that it lived inside "the AI part"
   and was found with `netstat`, not with a model.

> **Rule — absolute latency is a property of the machine; differences are properties of the
> system.** Every timing claim in this project is a *difference* (a command minus a baseline),
> so that constant transport costs cancel instead of compressing a ratio.

3. **Scores are not calibrated.** A bge-m3 cosine over the technique space was measured to
   live in the band [0.357, 0.677]. Assuming it behaves like a probability (spanning 0 to 1,
   comparable across queries) produced a bug: the first fusion implementation rescaled each
   query's candidates to a 0–1 range, which pinned the top candidate to exactly 1.0 on every
   query, and every session reported a confidence of exactly 0.500. The fix was a fixed affine
   map anchored to the measured band. **Measure the range of your score before you interpret
   it** — the same lesson Chapter 9 will show again inside the rough sets, at much higher
   stakes.

## Chapter 2 — Neural networks as plumbing

### A neuron is a dot product; a network is a composition of functions

Here is the entire moving part. A single neuron computes:

```
output = activation( w · x + b )
```

where `x` is the input vector, `w` a learned weight vector, `b` a learned bias, and
`activation` a fixed nonlinear function (historically a sigmoid or ReLU — a "kink" in the
curve). That is it. Stack neurons into a layer and a layer is a matrix multiply; stack layers
and you have a composition of functions — a long expression like `f3(f2(f1(x)))` where every
`f` is cheap and the composition is arbitrarily expressive.

The analogy that lands for a systems person: **the weights are a lookup table that
interpolates.** A classic hash table returns exact matches; a trained network returns *smooth*
answers for inputs it has never seen, because nearby inputs share arithmetic paths. That
smoothness is the entire appeal and the entire danger. It gives you generalisation (a command
line the embedding never saw still retrieves a sensible technique) and it gives you
**overfitting** — memorising the training set so precisely that the interpolation is really a
cache. The project met overfitting directly in its granular layer (Chapter 9): a table whose
singleton "granules" are pure by definition looked like an excellent classifier on training
data, and the fix was to exclude those singletons from the evidence pool.

### Training is hill-climbing with a compass

Nobody writes the weights. They are found by **gradient descent**:

1. Run the function on a training example; compute the **loss** — a number saying how wrong
   the output is (e.g. the predicted class was not the labelled class).
2. Compute the **gradient** of the loss with respect to every weight — the direction in which
   each weight should move to reduce the loss. For a composition of functions, the gradient
   is the chain rule applied mechanically.
3. Nudge every weight a small step against the gradient. Repeat millions of times.

The automatic computation of step 2 for a composition of functions is **backpropagation**,
and it is worth stating plainly what it is: *reverse-mode automatic differentiation*. If you
have ever computed sensitivities backwards through a netlist or a pipeline — "how much does
the output move if this intermediate moves by epsilon" — you have done the arithmetic
backpropagation does. There is no magic ingredient. The magic is that with enough data, the
hill-climbing finds a table that interpolates usefully.

Two consequences of this picture that matter later:

- **Training is offline and expensive; inference is online and cheap.** The weights are a
  *derived artifact* — a file. This project never trains anything at runtime. Its two neural
  components are frozen weights on disk (the embedding model) and a quantised local language
  model. Everything the honeypot *decides* is deterministic code over those outputs.
- **What a model has learned is a function of what it was trained on, full stop.** An
  embedding model that never saw shell syntax still does useful work because command lines
  share words with technique descriptions. This is why the project treats the neural arms as
  *evidence* that feeds a symbolic reasoner, not as oracles.

### In context: where this project actually trains nothing

Notable by its absence: there is no gradient descent anywhere in this repository. The
"neuro" in neuro-symbolic refers to the two frozen neural models (the embedder and the
renderer). The reasoning core is knowledge and set logic. That is a deliberate architectural
choice, and Chapter 9 shows the payoff — every verdict the honeypot produces comes with an
inspectable explanation (which granules, which candidates, which survived), which a trained
black box cannot give you.

## Chapter 3 — Transformers, and what a language model is at runtime

### Tokens, embeddings, and the residual stream

A language model like the ones used here (a 3B-parameter abliterated Qwen, an optional 27B
Bonsai) processes text in three steps:

1. **Tokenise.** The text is split into tokens — sub-word pieces, roughly ¾ of a word each.
   `cat /etc/shadow` becomes maybe six token ids. Each id is a small integer.
2. **Embed.** Each token id is looked up in a learned table, producing a vector — the same
   idea as Chapter 1, but the table is part of the model, not a separate model.
3. **Transform.** A stack of ~30–60 identical blocks rewrites the sequence of vectors. Each
   block is two parts: a **self-attention** sub-layer (vectors exchange information with each
   other) and a small feed-forward network (each vector is transformed independently). The
   output of each block is added back into the stream (a *residual* connection — hence
   "residual stream"), which is why very deep stacks still train.

The entire model is then just this loop applied many times over a sequence of vectors. What
remains surprising is how expressive the attention part is.

### Attention is content-addressable memory

Self-attention, for one position in the sequence, does three things:

- turn its current vector into three derived vectors: a **query** (what am I looking for?),
  a **key** (how should I be found?), and a **value** (what do I offer if found?);
- compare its query against every position's key — a dot product each — and normalise the
  scores with a softmax into weights that sum to 1;
- return the weighted sum of every position's value.

That is a **content-addressable lookup with soft keys**: a CAM that returns a blend of
everything that fuzzy-matches, and where the query, the keys, and the stored values are all
learned. A real hardware CAM returns the one exact match; attention returns *all* matches
blended by relevance. "He dumped the ***" completes correctly because the token's query
matches the keys of tokens far to the left ("dumped", "credentials") and pulls their values
into the stream. Run the comparison against every position for every position and you see the
quadratic cost — O(n²) — that every systems engineer implementing inference cares about.

One more component matters for causality: each position's key comparison is **masked** so a
position can only attend to itself and earlier positions. A decoder-only model therefore
computes, for each position, a probability distribution over the next token. Training is
nothing but: "repeat this prediction over trillions of tokens of text." The entire
impression of understanding is a by-product of being extremely good at one prediction task.

### What this means at inference time — the parts a systems person recognises

This project runs language models locally via Ollama, and the operational facts are the
interesting ones:

- **The KV cache is a write-back cache.** During generation, each new token's key/value
  vectors depend on all previous tokens; without caching, generating token n would recompute
  everything. The **KV cache** stores the key/value states of the prefix, and each new token
  only computes its own. It is exactly the caching discipline you already know: pay once per
  prefix, append per step. It is also why long sessions cost memory: the cache *is* the
  context window.
- **The context window is RAM.** A model with an 8k-token window is a process with an 8k-row
  working set: exceed it and old tokens are evicted (or the call fails). In this project the
  renderer is given only the *canonical reply to copy* — never a growing transcript — which
  keeps the window small and deterministic on purpose (Chapter 11).
- **The weights are a quantised file on disk.** Models ship in GGUF format, typically
  Q4_K_M: weights compressed to ~4.5 bits each with error-feedback corrections, the way you'd
  compress any signal tensor with a tolerance for loss. The RTX 4060 (8 GB) hosts the whole
  loop because a 3B model at Q4 is ~2 GB resident. Everything else (the embedder, the
  reasoner) is milliseconds of CPU work.
- **Cold start is model-load, not compute.** The first render after idle pays loading the
  weights into VRAM (~2.2 s here); warm renders are ~65–685 ms. Any measurement of the
  renderer must distinguish the two — the project's renderer gate warms up before measuring.
- **Decoding is autoregressive sampling.** At each step the model emits a distribution over
  the next token; a sampler picks one (with a temperature controlling randomness). Generation
  cost is therefore *per token*, and the only budget knob is **`num_predict`** — the maximum
  number of tokens to emit.

### The two inference bugs that looked like broken science

Two failures during this project are worth more than any successful run, because both
produced results that were *wrong but plausible*:

1. **Reasoning models answer in a field nobody reads.** The cloud judge model
   (`gpt-oss:120b-cloud`) is a *reasoning* model: it writes a chain of thought first, then the
   answer. Its API returns the chain of thought in a field called `thinking` and the final
   answer in `content`. The harness read only `content` — which was **empty for every reply**
   — and concluded the judge produced no verdicts. The model was fine; the reader was blind.
   (This is the same shape as reading `/dev/null` and calling the disk dead.)
2. **The reasoning shares the budget with the answer.** At `num_predict = 80`, the chain of
   thought consumed the entire token budget on 65 of 67 items, cutting the JSON verdict
   mid-sentence — every item scored "unclear." A truncation artifact was about to be reported
   as an insensitive instrument. Giving the judge 768 tokens moved its measured sensitivity
   from 0.00 to 0.95 — the difference between "this judge is blind" and "this judge is the
   best instrument we have," caused entirely by a buffer size.

Both bugs produced output that looked exactly like honest negative results. That is the
recurring theme of Part III: **an instrument must be measured on known-answer inputs before
its verdicts mean anything.**
