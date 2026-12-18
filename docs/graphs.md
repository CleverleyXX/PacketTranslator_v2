# Report graphs

`python3 scripts/graphs.py` draws every graph from the logs into `output/graphs/`, as a PNG (200 dpi) plus a CSV of the numbers behind it, for the report's tables. Only captures explained by both models are drawn, using the newest run of each. The PNGs group captures by recording day, and the CSVs list every capture. Rerun it after any new runs.

| Graph | Source | What it shows |
|---|---|---|
| `blind_errors.png` | newest `output/blind_results_*.csv` (from `scripts/blind_set.py`) | Replies with each kind of error, graded blind |
| `flag_test.png` | newest `output/flag_test_*.csv` (typed in by hand from the live test) | Planned events seen and flagged |
| `llm_speed.png` | `logs/llm_runs.csv` | Output tokens per second, per capture group and model |
| `context_use.png` | `logs/llm_runs.csv` | Prompt and reply tokens as a share of the context limit |
| `flags_vs_prompt.png` | `logs/llm_runs.csv`, `logs/pipeline_runs.csv` | Prompt + reply tokens against flags per digest, with a straight-line fit per model and how many flags it predicts fit in the context |
| `pipeline_stages.png` | `logs/pipeline_runs.csv` | Time in code stages (parse, flags, digest) against LLM time |
| `scorecard_auto.png` | `output/scorecard_auto.csv` | Automatic checks per model: filters copied, headings, numbers backed by the digest |
| `context_budget.png` | `logs/context_budget.csv` | Prompt tokens per digest section, for the busiest digest |
| `context_sweep.png` | `logs/context_sweep.csv` | Speed and share of the model on the GPU at each context size |

## Findings as of 2026-12-13 (44 captures, 40 of them from the mirror port)
- **Blind grading** (12 captures, 24 replies, graded by an AI assistant that did not know the model). Replies with at least one error: Qwen3 6 of 12, Phi-4 4 of 12. Flags explained correctly: Qwen3 45 of 53, Phi-4 53 of 53. All 8 flags Qwen3 lost were in two replies that left out the severity. No unsupported claims and no overstatement from either model. None of the differences in error types is significant.
- **Automatic checks** (44 captures per model). Numbers not in the digest: Qwen3 10 of 543, Phi-4 26 of 728. Filters copied exactly: Qwen3 165 of 188, Phi-4 182 of 188. Five Qwen3 replies left out every filter.
- **Live flag test.** 23 of 23 planned events were flagged, and 5 of 5 near misses were not. See `tests/live_flag_test/README.md`.
- **Context.** Highest use is still 84% (Qwen3) and 70% (Phi-4). No reply was cut off and no digest was trimmed. A flag costs about 350 tokens for Qwen3 (about 14 fit) and 296 for Phi-4 (about 18).
- **Speed.** Median 36.7 tokens per second for Qwen3 and 24.6 for Phi-4, with other programs using part of the GPU. Fully on the GPU, both ran at about 44 to 46.

## Findings as of 2026-12-08 (14 captures, 10 of them whole-network; final runs)
Settings: context 8,192, flag cap 10, services cap 10, budget check, reply cap 1,600.
- **Context.** Highest use was 74% (Qwen3) and 67% (Phi-4), with no trimming needed. From `flags_vs_prompt.png`: about 320 tokens per flag for Qwen3 (about 15 flags fit) and 284 for Phi-4 (about 19). Before the services cap, the 9-flag capture took 6,314 tokens with Qwen3, more than the old 6,144.
- **Flags.** 47 of the 48 flags on real traffic were `plaintext_protocol` (link-local SNMP, HTTP-alt on 8080, HTTP to package mirrors). One was `unusual_port`.
- **Speed is confounded.** Desktop apps held about 700 MiB of GPU memory, so the models ran 90 to 93% on the GPU: Qwen3 median 33.5 tok/s and Phi-4 18.8, against 42 to 46 when fully on the GPU. Compare speeds only at equal `gpu_percent`.
- **Scorecard.** Filters copied exactly: Qwen3 39 of 60 (it leaves them out when it summarises several flags), Phi-4 59 of 60. Numbers not in the digest: Qwen3 4 (all "gigabyte" scale errors), Phi-4 7 (all garbled long figures). Grading by hand found about 3 times as many errors as these checks. See the session notes for the graded results.

## Findings as of 2026-11-29
- **Speed.** Qwen3 ran at 40 to 44 tokens per second on every capture, and Phi-4 at 35 to 45. Both are far faster than reading speed.
- **The LLM is the pipeline's cost.** It takes 95.8% of the run time on the 146,354-packet capture and over 99% on the others. Parsing that capture took 1.58 s against 36 s for the two explanations.
- **Context.** The seven-flag synthetic digest used 91% of Qwen3's 6,144-token context. Real captures so far used 42 to 67%. See `docs/context_limits.md`.
- **Scorecard.** Both models copied all 11 Wireshark filters exactly and used all four headings. 51 of 52 numbers (Qwen3) and 65 of 66 (Phi-4) matched a figure in the digest. The two that didn't were real errors. This chart covers only what code can check. Wrong-meaning errors need the human grading in `docs/scorecard.md`.
- **Prompt size.** Flags (about 230 tokens each for Qwen3) and `top_flows` (about 1,100) are the largest sections.
- **Context sweep.** Both models hold full speed up to 8,192 tokens. Past that, part of the model moves to the CPU, and at 12,288 Qwen3 drops to 27 and Phi-4 to 21 tokens per second.

## Style
The two models keep the same colours in every graph: blue `#257de0` for Qwen3, orange `#f47230` for Phi-4. That pair passes the colour-blindness and contrast checks of the palette validator (worst colour-blind separation ΔE 26.6, target ≥ 8). Orange is slightly below 3:1 contrast against white, so every bar carries its value as text and every graph has a CSV table. Grey marks the de-emphasised part of a bar (LLM time, the reply), and every grey part is labelled. Legends sit outside the plot, and the source of each graph is printed under it.
