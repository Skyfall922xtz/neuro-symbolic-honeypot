# SLM re-rank analysis — `llama3.2:latest`

Paired observations: **398**. Every observation is matched against its cached model reply, so these numbers reproduce without re-running the model.

## Headline

| question | answer |
|---|---|
| does the model agree with the granular top-1? | **8.5%** |
| granular layer top-1 accuracy | 11.1% |
| model top-1 accuracy | 10.6% |
| how often the model overrides the granular top-1 | 364 / 398 (91.5%) |
| **when it overrides, how often is it right?** | **8.5%** |
| ground truth moved UP / DOWN / unchanged | 43 / 51 / 27 |
| net movement of the ground truth | **-8** |
| replies the JSON parser could not read | 56 (14.1%) |

## Confidence calibration

| | mean confidence | n |
|---|---|---|
| model's top-1 was CORRECT | 0.783 | 42 |
| model's top-1 was WRONG | 0.671 | 356 |
