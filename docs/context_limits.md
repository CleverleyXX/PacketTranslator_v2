# Context limits

The model's context window has to hold the instructions, the whole digest and the reply. If the prompt overflows, Ollama quietly drops the start of it, and the explanation is built on a partial digest. This document measures where the tokens go, what a bigger window costs on this machine, and lays out the options.

Measured on 2026-11-29: RTX 4070 (12 GB), Ollama 0.40.16, `qwen3:14b` and `phi4:14b`, current setting `LLM_NUM_CTX = 6144`, `LLM_MAX_OUTPUT_TOKENS = 1200`.

## 1. Where the tokens go
Measured with `scripts/context_budget.py`: each digest section is removed in turn, and the change in Ollama's prompt token count is that section's cost. These are exact counts, not estimates. Full results are in `logs/context_budget.csv`, and the graph is `output/graphs/context_budget.png`.

Qwen3 tokens per section (Phi-4 needs 20 to 30% fewer, because Qwen3 splits numbers into single digits):

| Digest | Prompt | Instructions | top_flows | top_talkers | flags | services | dns_queries | top_ports |
|---|---|---|---|---|---|---|---|---|
| Quiet PC capture (0 flags) | 2,214 | 304 | 1,047 | 450 | 3 | 65 | 16 | 142 |
| PC 11-03 19:13 (1 flag) | 2,850 | 304 | 1,127 | 507 | 186 | 84 | 133 | 197 |
| Pi 11-16 (1 flag) | 2,814 | 304 | 1,112 | 453 | 248 | 154 | 44 | 297 |
| PC 07-24, 146k packets (2 flags) | 3,608 | 304 | 1,202 | 555 | 370 | 87 | 399 | 204 |
| Synthetic test (7 flags) | 4,519 | 304 | 1,048 | 453 | 1,588 | 651 | 53 | 276 |

What this shows:
- **Fixed cost of about 2,200 tokens** on any capture: the instructions (304), `top_flows` (about 1,100, roughly 75 per flow), `top_talkers` (about 500) and the smaller tables.
- **Each flag costs about 230 prompt tokens** in Qwen3 (160 in Phi-4), plus about 90 more in the reply, because every flag gets its own paragraph.
- **`services` has no cap.** The scan in the synthetic capture added 66 one-port entries ("TCP/1000", "TCP/1001"...) costing 651 tokens. The same ports are already summarised in the port-scan flag.
- The reply ran to 1,048 tokens on the seven-flag digest, close to the 1,200 output cap.

### When it overflows
The flag stage keeps up to 10 flags per rule, and there are 6 rules, so a digest can carry up to 60 flags. Estimates below take the synthetic digest without its flags (2,931 tokens), add 227 per flag, and allow about 400 reply tokens plus 90 per flag.

| Flags in the digest | Qwen3 prompt + reply (estimate) | Fits in 6,144? | Fits in 8,192? |
|---|---|---|---|
| 0 to 2 (real captures, measured) | 2,600 to 4,100 | Yes | Yes |
| 7 (synthetic, measured) | 5,567 | Yes, at 91% | Yes |
| 10 | about 6,500, and the reply passes its 1,200 cap | **No** | Yes, but the reply is cut off unless H |
| 15 | about 8,300 | No | **No** |
| 60 (the current maximum) | about 16,500 prompt + 1,200 reply | No | No |

So a whole-network capture with around ten flags already overflows at 6,144. No context size that fits on this GPU can hold the worst case, so the digest has to be limited whatever the window size.

## 2. What a bigger window costs
Measured with `scripts/context_sweep.py`, using the synthetic digest at each size. Results are in `logs/context_sweep.csv`, and the graph is `output/graphs/context_sweep.png`.

| Context | Qwen3 speed | Qwen3 on GPU | Phi-4 speed | Phi-4 on GPU | Card memory peak |
|---|---|---|---|---|---|
| 6,144 | 43.8 tok/s | 100% | 45.6 tok/s | 100% | 10.7 GB |
| **8,192** | **43.7 tok/s** | **100%** | **45.7 tok/s** | **100%** | 10.7 to 10.9 GB |
| 10,240 | 36.0 tok/s | 93% | 29.5 tok/s | 92% | 10.8 to 10.9 GB |
| 12,288 | 27.4 tok/s | 91% | 20.6 tok/s | 88% | 10.9 GB |

- **8,192 costs nothing.** Both models stay entirely on the GPU at full speed. This corrects the comment in `config.py`, which says 8,192 spills onto the CPU at half speed. That was true when it was written, but no longer is with the current Ollama and driver. (The desktop uses about 0.8 GB of the card, so a busier desktop could change this.)
- **Past 8,192, part of the model moves to the CPU** and speed drops: by 18% (Qwen3) and 35% (Phi-4) at 10,240, and by 37% and 55% at 12,288. Phi-4 suffers more than Qwen3.
- **Context size changes the output.** With the same seed and temperature 0, Qwen3's reply was 1,048 tokens at 6,144 and 8,192, but 1,051 at 10,240 and 1,064 at 12,288. Splitting the model between GPU and CPU changes the arithmetic slightly. **All runs that will be graded against each other must use the same context size.**

## 3. Options
| # | Option | Saves or adds | Cost | Notes |
|---|---|---|---|---|
| A | Raise `LLM_NUM_CTX` to 8,192 | +2,048 tokens of room | None measured | Rerun the graded explanations at the new size so all are comparable |
| B | Cap total flags (`FLAG_MAX_TOTAL`, about 8), keeping the highest severity, with the rest counted in `flags_omitted` | Up to about 12,000 tokens in the worst case | Low flags are summarised, not listed | Already supported: the prompt tells the model to report omitted flags |
| C | Cap `services` at the top N, plus one "other" total | Up to about 600 (synthetic) | None | The scan's ports are already in its flag |
| D | Fewer `top_flows` (15 to 8) and drop fields the flags repeat | About 500 | Less background detail | `top_flows` is the largest fixed cost |
| E | Shorter evidence lists (`FLAG_MAX_LISTED_VALUES` 10 to 5) | About 30 per scan or sweep flag | Fewer example ports and hosts | |
| F | Check the budget before sending: count prompt tokens with a one-token request (about 2 s), and if prompt + 1,200 reply would overflow, trim in the order B, C, D, E | Guarantees the prompt is never cut | About 2 s per run | Makes `truncated` impossible on the prompt side |
| G | Split busy digests: one call for the summary, one per group of flags | Unlimited flags | Several times the LLM time, and the parts must be joined | Only if B is not acceptable |
| H | Raise `LLM_MAX_OUTPUT_TOKENS` | Avoids cut-off replies | Room taken from the prompt | Seven flags already used 1,048 of 1,200 |

## 4. What was built (2026-12-08)
A, B, C and F are in place. The numbers come from 10 whole-network Pi captures (see `docs/graphs.md`, `flags_vs_prompt.png`).

| Option | Setting | How it works |
|---|---|---|
| A | `LLM_NUM_CTX = 8192` | All graded runs were rerun at this size |
| B | `FLAG_MAX_TOTAL = 10` (`config.py`) | After the per-rule cap, flags are sorted by severity, then bytes, and the first 10 are kept. The rest are counted per rule in `flags_omitted`, which the prompt already tells the model to report. On real traffic a flag costs about 350 tokens (prompt + reply) for Qwen3 and 300 for Phi-4, so about 14 and 18 fit. 10 leaves room for a busy digest |
| C | `TOP_N_SERVICES = 10` (`config.py`) | `services` lists the top 10 by bytes, then one `Other (N services)` entry holding the rest. The byte total is unchanged |
| F | `fit_to_context()` (`explain.py`) | Before each run, a one-token request counts the prompt. If prompt + `LLM_MAX_OUTPUT_TOKENS` would pass the context, the digest is trimmed one step at a time and counted again: drop the least severe flag (into `flags_omitted`), then `services` to 5, then `top_flows` to 8, then evidence lists to 5. What was removed goes into the digest as `trimmed_for_context` and into `logs/llm_runs.csv` as `trimmed` |

Effect on the benchmark: the check request is the one that loads the model and reads the prompt, so `load_seconds` and `prompt_seconds` come from it. The real request then finds the prompt cached. `total_seconds` covers both. `budget_seconds` and `untrimmed_prompt_tokens` are logged too. Tested live: at 8,192 the busiest capture (5,764 prompt tokens) needs no trimming. With the context forced to 6,144 it dropped the four least severe flags and fit.

## 5. Recommendation (2026-11-29)
1. **A now.** It's free, and it doubles the headroom between the current worst real digest (3,608) and the limit.
2. **B, C and F together** before whole-network captures start. B and C remove the unbounded parts. F makes overflow impossible instead of unlikely, and records what was trimmed so the explanation can say so.
3. Keep D and E in reserve, and avoid G unless participants need every low flag listed.
4. Record the context size with every run (`context_length` is already in `logs/llm_runs.csv`), and regrade only like with like.

## Measuring again
```bash
python3 scripts/context_budget.py                 # tokens per section, every digest, both models
python3 scripts/context_sweep.py                  # speed and memory at 6144 / 8192 / 10240 / 12288
python3 scripts/context_sweep.py --sizes 8192 9216
python3 scripts/graphs.py                         # redraws context_budget.png and context_sweep.png
```
Each LLM run now also logs, from `nvidia-smi` and `/proc/meminfo`: card memory before and at peak, mean GPU use, peak power, and system RAM before and at peak (`scripts/resources.py`). The GPU figures cover the whole card, including the desktop.
