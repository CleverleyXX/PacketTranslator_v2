"""Measure how many prompt tokens each section of a digest costs, per model.

Ollama has no tokenizer endpoint, so each count comes from a real request that stops after
one output token: the prompt is the one explain.py sends, once whole and once with a single
digest section removed. The difference is that section's cost. Ollama reports the full
prompt count even when the prompt is cached, so repeated requests are cheap and exact.

Results are printed and written to logs/context_budget.csv. Nothing in output/ is changed.

Usage: python3 scripts/context_budget.py [digest.json ...] [--model TAG ...]
       (default: every digest in output/, every model in config.LLM_MODELS)
"""
import argparse
import csv
import json
from datetime import datetime
from pathlib import Path

import requests

import config
from explain import SYSTEM_PROMPT, _unload_others

FIELDS = ["run_at", "digest", "model", "section", "items", "tokens", "share_of_prompt",
          "prompt_tokens", "context_length"]


def prompt_tokens(model: str, digest: dict) -> int:
    body = {
        "model": model, "stream": False, "think": config.LLM_THINK,
        "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                     {"role": "user", "content": "Traffic digest:\n"
                      + json.dumps(digest, separators=(",", ":"))}],
        # A big context so nothing is cut while measuring; num_predict 1 keeps it fast.
        "options": {"num_ctx": 16384, "num_predict": 1, "temperature": 0},
    }
    reply = requests.post(f"{config.OLLAMA_URL}/api/chat", json=body, timeout=config.LLM_TIMEOUT_SECONDS)
    if reply.status_code == 400 and "think" in reply.text:
        del body["think"]
        reply = requests.post(f"{config.OLLAMA_URL}/api/chat", json=body, timeout=config.LLM_TIMEOUT_SECONDS)
    reply.raise_for_status()
    return reply.json()["prompt_eval_count"]


def budget(digest_path: Path, model: str) -> list[dict]:
    digest = json.loads(digest_path.read_text())
    full = prompt_tokens(model, digest)
    fixed = prompt_tokens(model, {})
    rows = [{"section": "(instructions + wrapper)", "items": "", "tokens": fixed}]
    for key, value in digest.items():
        without = {k: v for k, v in digest.items() if k != key}
        items = len(value) if isinstance(value, (list, dict)) else ""
        rows.append({"section": key, "items": items, "tokens": full - prompt_tokens(model, without)})
    run_at = datetime.now().isoformat(timespec="seconds")
    for row in rows:
        row.update(run_at=run_at, digest=digest_path.name, model=model, prompt_tokens=full,
                   share_of_prompt=round(row["tokens"] / full, 3), context_length=config.LLM_NUM_CTX)
    return rows


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("digests", nargs="*", type=Path)
    parser.add_argument("--model", action="append", help="Ollama tag; repeat for several")
    args = parser.parse_args()
    digests = args.digests or sorted(p for p in config.OUTPUT_DIR.glob("digest_*.json") if "%" not in p.name)

    all_rows = []
    for model in args.model or config.LLM_MODELS:
        _unload_others(model)
        for digest_path in digests:
            rows = budget(digest_path, model)
            all_rows += rows
            print(f"\n{digest_path.name}  {model}: {rows[0]['prompt_tokens']} prompt tokens "
                  f"of {config.LLM_NUM_CTX} (before the reply)")
            for row in sorted(rows, key=lambda r: -r["tokens"]):
                print(f"  {row['section']:<26} {str(row['items']):>5} items {row['tokens']:>6} tokens "
                      f"{100 * row['share_of_prompt']:5.1f}%")

    config.LOGS_DIR.mkdir(exist_ok=True)
    out = config.LOGS_DIR / "context_budget.csv"
    with out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        writer.writerows(all_rows)
    print(f"\n-> {out}")
