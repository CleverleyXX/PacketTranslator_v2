"""Run one digest through each model at several context sizes and log speed and memory.

Answers the question behind the context limit: what does a bigger context cost on this GPU?
Explanations are not saved over the real ones; only logs/context_sweep.csv is written.

Usage: python3 scripts/context_sweep.py [digest.json] [--sizes 6144 8192 ...] [--model TAG ...]
       (default: the synthetic digest, 6144 8192 10240 12288, every model in config.LLM_MODELS)
"""
import argparse
from pathlib import Path

import config
import explain

FIELDS = ["num_ctx"] + explain.CSV_FIELDS

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("digest", nargs="?", type=Path, default=config.OUTPUT_DIR / "digest_synthetic_flags.json")
    parser.add_argument("--sizes", nargs="+", type=int, default=[6144, 8192, 10240, 12288])
    parser.add_argument("--model", action="append", help="Ollama tag; repeat for several")
    args = parser.parse_args()

    for model in args.model or config.LLM_MODELS:
        for size in args.sizes:
            config.LLM_NUM_CTX = size  # explain() reads it at call time
            m = explain.explain(args.digest, model)["metrics"]
            explain.append_csv(config.LOGS_DIR / "context_sweep.csv", FIELDS, {"num_ctx": size, **m})
            print(f"{model} ctx {size}: {m['tokens_per_second']} tok/s, total {m['total_seconds']} s, "
                  f"{m['gpu_percent']}% on GPU, GPU mem peak {m['gpu_mem_peak_mib']} MiB, "
                  f"RAM peak {m['ram_used_peak_mib']} MiB")
