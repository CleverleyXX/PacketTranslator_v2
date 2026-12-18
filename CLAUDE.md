# AI use disclosure

This project was built with help from Claude (Anthropic), used through Claude Code.

**Claude assisted with:**
- Writing and revising the code, tests and documentation in this repository
- An automated review of the code on 2026-12-17, the ten fixes that followed, and their tests
- The evaluation: it graded one blind set alone, graded a second set separately from the student, and proposed starting error, advice and flag counts for the student's final review
- Cost research and drafting for the report

**The student** set the project's goals and scope, ran the captures and live tests on their own network, made the design decisions, graded the second set blind, and made the final decision on every score in the final review.

**Not the same as the models under study.** Qwen3 14B and Phi-4 14B run locally through Ollama and write the traffic explanations. Claude is not part of the pipeline, and the software does not send network data to it.

---

# Project notes for AI assistants and reviewers

Home network capture -> flows -> flag rules -> JSON digest -> local LLM explanation. Student capstone, run by one person on one PC, a Raspberry Pi and a mirrored switch port.

Tests: `python3 -m unittest discover tests`

## Rules
- Code does all counting and detection. The LLM only explains the digest, and never receives raw packets.
- Never commit captures, `output/`, `runs/`, `logs/*.csv` or `scripts/config_local.py`: they hold real addresses. Tracked files use example addresses only.
- Anonymize only what is shared. The local models get real digests.
- Nothing may overwrite an earlier run, grading sheet or key.
- The grading page and `blind_set.py build` must never reveal which model wrote a reply.

## Settled decisions, not bugs
- One flag per unique connection. Flags are not grouped, because 14B models need simple input.
- The flag and service caps exist to fit the 8,192-token context.
- Model settings are fixed so that runs stay comparable: temperature 0, seed 480, thinking off.
- Batch processing, not real time. Zeek and Pi-hole were dropped.
- `tests/live_flag_test/stage_flag_events.ps1` has two known wrong expected answers. It is kept as the record of the test that was run.

## Where bugs matter most
1. `parse_pcap.py`, `flags.py`, `digester.py`: a wrong count or flag reaches every later result.
2. `anonymize.py`: a missed address or name leaks private data.
3. `scorecard.py`, `blind_set.py`, `grading_page.py`, `graphs.py`: errors change reported results.
4. `review.py`: serves pages on this PC, or to the whole home network with `--lan`.
