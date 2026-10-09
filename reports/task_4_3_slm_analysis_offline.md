# SLM re-rank analysis — `bonsai-27b`

Paired observations: **20**. Every observation is matched against its cached model reply, so these numbers reproduce without re-running the model.

## Headline

| question | answer |
|---|---|
| does the model agree with the granular top-1? | **20.0%** |
| granular layer top-1 accuracy | 0.0% |
| model top-1 accuracy | 15.0% |
| how often the model overrides the granular top-1 | 16 / 20 (80.0%) |
| **when it overrides, how often is it right?** | **18.8%** |
| ground truth moved UP / DOWN / unchanged | 3 / 0 / 0 |
| net movement of the ground truth | **+3** |
| replies the JSON parser could not read | 0 (0.0%) |

## Confidence calibration

| | mean confidence | n |
|---|---|---|
| model's top-1 was CORRECT | 0.960 | 3 |
| model's top-1 was WRONG | 0.944 | 17 |
