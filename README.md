# PacketTranslator
This is a research/ educational project meant to enable users to translate realtime packet capture into human readable terms.

**AI use:** this project was built with help from Claude (Anthropic). See [CLAUDE.md](CLAUDE.md) for what it did.

## Installing
See **[INSTALL.md](INSTALL.md)**: requirements, setup on the PC and the Pi, the switch mirror port, a first run, and troubleshooting.

## Running it
Site-specific settings go in `scripts/config_local.py` (copy `scripts/config_local.example.py`).

```bash
python3 scripts/run_pipeline.py                 # newest capture: parse, flags, digest, both models
python3 scripts/run_pipeline.py --fetch --new   # pull captures from the Pi, process every new one
python3 scripts/scorecard.py                    # automatic checks on the explanations
python3 scripts/scorecard.py --sheet NAME       # blank grading sheet, see docs/scorecard.md
python3 scripts/blind_set.py build NAME CAPTURE...   # blind grading set with a sealed key
python3 scripts/grading_page.py NAME             # browser page for grading that set, exports SHEET.csv
python3 scripts/blind_set.py results NAME SHEET.csv  # join finished grades to the models
python3 scripts/traffic_generator.py PI_ADDRESS  # planned test traffic for the flag rules, run on a laptop
python3 scripts/check_flows.py captures/*.pcap  # parser vs tshark, conversation by conversation
python3 scripts/compare_zeek.py                 # parser vs tshark vs Zeek
python3 -m unittest discover tests              # flag rules against a capture with a known answer
python3 scripts/pi_setup.py                     # install or restart the capture service on the Pi
python3 scripts/anonymize.py                    # anonymized copies of digests and explanations -> output/anon/
python3 scripts/graphs.py                       # report graphs (PNG + CSV) -> output/graphs/
python3 scripts/context_budget.py               # prompt tokens per digest section, per model
python3 scripts/context_sweep.py                # speed and memory at several context sizes
python3 scripts/filters.py --check --install    # saved Wireshark/tcpdump filters, tested, into a Wireshark profile
python3 scripts/review.py --grader NAME         # read, grade and question the explanations in a browser, see docs/review.md
```

Docs: `INSTALL.md` (setup), `docs/review.md` (the review page), `docs/scorecard.md` (grading), `docs/anonymization.md` (before anything is shared), `docs/context_limits.md` (the context budget), `docs/graphs.md` (report graphs and findings), `docs/filters.md` and `filters/FILTERS.md` (saved filters), `docs/zeek_decision.md` (why Zeek is not used), `tests/live_flag_test/README.md` (live test of the flag rules).

Every LLM run keeps its exact input in its own folder, `runs/<capture>/<date>_<time>_<model>/`: the instructions, the digest as sent, the reply, the full request, and the model's Ollama settings. Nothing there is overwritten. `runs/index.csv` lists the runs, and a matching `prompt_sha256` proves two runs had the same prompt. The digests are real, so `runs/` is gitignored and must not be shared.

Each LLM run also logs GPU memory, GPU use and power (from `nvidia-smi`) and system RAM to `logs/llm_runs.csv`. Grading sheets (`scorecard.py --sheet`) give graders anonymized copies only. The key to undo the anonymization is `output/anon/mapping.json`, which stays on this machine.
