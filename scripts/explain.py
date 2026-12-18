"""Stage 4: have a local LLM explain a TrafficDigest in plain language.

The model gets the digest JSON and nothing else. It explains the flags that the rule
stage raised and never raises its own. Before each run the prompt is counted, and if it
would not leave room for the reply the digest is trimmed (fit_to_context). Each run
saves the explanation plus speed and memory figures, appends one row to
logs/llm_runs.csv for the benchmark, and keeps the exact prompt in runs/ (run_record.py).

Usage: python3 scripts/explain.py [digest.json] [--model TAG ...]
       (default: newest digest in output/, every model in config.LLM_MODELS)
"""
import argparse
import csv
import json
import time
from datetime import datetime
from pathlib import Path

import requests

import config
import run_record
from resources import FIELDS as RESOURCE_FIELDS, ResourceSampler

SYSTEM_PROMPT = """\
You explain home network traffic to the people who live in the home. They are not
network engineers.

You will be given a JSON digest of one capture. It was produced by code, and its
"flags" list holds everything the code found worth a look. Rules:

- Use only facts that appear in the digest. Do not guess device types, owners,
  applications, locations or company names that the digest does not state.
- Copy numbers, IP addresses, ports and names exactly as they appear.
- Do not add findings of your own. If "flags" is empty, say nothing was flagged.
- A flag means "worth a look", not "this is an attack". Do not overstate it.
- If the digest cannot answer something, say so instead of filling the gap.

Write these four sections with these exact headings:

## Summary
Two or three sentences: when the capture ran, how long, and how much traffic.

## Main activity
Which devices and services carried the most traffic, with the figures.

## Flags
One short paragraph per flag: what was seen, why it was flagged, its severity, and
the Wireshark filter to check it. If flags were omitted, say how many.

## What to check
Up to three concrete next steps that follow from the flags. If there are no flags,
say no action is needed.
"""

CSV_FIELDS = ["run_at", "digest", "model", "prompt_tokens", "output_tokens",
              "load_seconds", "prompt_seconds", "output_seconds", "total_seconds",
              "tokens_per_second", "model_bytes", "vram_bytes", "gpu_percent",
              "context_length", "truncated", "budget_seconds", "untrimmed_prompt_tokens",
              "trimmed"] + RESOURCE_FIELDS


def newest_digest() -> Path:
    digests = sorted(config.OUTPUT_DIR.glob("digest_*.json"), key=lambda p: p.stat().st_mtime)
    if not digests:
        raise SystemExit(f"No digest_*.json in {config.OUTPUT_DIR}. Run digester.py first.")
    return digests[-1]


def _loaded_model(model: str) -> dict:
    """Memory figures for a loaded model, from Ollama's own accounting."""
    running = requests.get(f"{config.OLLAMA_URL}/api/ps", timeout=10).json().get("models", [])
    return next((m for m in running if m.get("name") == model), {})


def _unload_others(keep: str) -> None:
    # Two 9 GB models cannot share a 12 GB card, and a leftover one skews load times.
    running = requests.get(f"{config.OLLAMA_URL}/api/ps", timeout=10).json().get("models", [])
    for m in running:
        if m["name"] != keep:
            requests.post(f"{config.OLLAMA_URL}/api/generate",
                          json={"model": m["name"], "keep_alive": 0}, timeout=60)


def _body(model: str, digest: dict, num_predict: int) -> dict:
    # Compact JSON: indentation costs tokens and tells the model nothing.
    text = json.dumps(digest, separators=(",", ":"))
    return {
        "model": model,
        "stream": False,
        "think": config.LLM_THINK,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Traffic digest:\n{text}"},
        ],
        "options": {
            "num_ctx": config.LLM_NUM_CTX,
            "num_predict": num_predict,
            "temperature": config.LLM_TEMPERATURE,
            "seed": config.LLM_SEED,
        },
    }


def _chat(body: dict) -> dict:
    reply = requests.post(f"{config.OLLAMA_URL}/api/chat", json=body, timeout=config.LLM_TIMEOUT_SECONDS)
    if reply.status_code == 400 and "think" in reply.text:
        # Models without a thinking mode reject the option outright.
        del body["think"]
        reply = requests.post(f"{config.OLLAMA_URL}/api/chat", json=body, timeout=config.LLM_TIMEOUT_SECONDS)
    reply.raise_for_status()
    return reply.json()


# Ways to shrink a digest, in the order docs/context_limits.md gives (B, C, D, E).
# Each returns a note on what it removed, or None when it has nothing left to remove.
def _drop_flag(d: dict) -> str | None:
    if not d["flags"]:
        return None
    rule = d["flags"].pop()["rule"]  # flags are sorted most severe first, so the last is the least
    d["flags_omitted"][rule] = d["flags_omitted"].get(rule, 0) + 1
    return f"dropped one {rule} flag"


def _shrink_services(d: dict) -> str | None:
    keep = 5
    named = [k for k in d["services"] if not k.startswith("Other (")]
    if len(named) <= keep:
        return None
    other_count = sum(int(k[7:].split()[0]) for k in d["services"] if k.startswith("Other ("))
    rest = named[keep:]
    other = sum(d["services"][k] for k in d["services"] if k not in named[:keep])
    d["services"] = {k: d["services"][k] for k in named[:keep]}
    d["services"][f"Other ({other_count + len(rest)} services)"] = other
    return f"services cut to the top {keep}"


def _shrink_top_flows(d: dict) -> str | None:
    keep = 8
    if len(d["top_flows"]) <= keep:
        return None
    d["top_flows"] = d["top_flows"][:keep]
    return f"top_flows cut to {keep}"


def _shrink_evidence(d: dict) -> str | None:
    keep, changed = 5, False
    for flag in d["flags"]:
        for key, value in flag["evidence"].items():
            if isinstance(value, list) and len(value) > keep:
                flag["evidence"][key] = value[:keep]
                changed = True
    return f"evidence lists cut to {keep}" if changed else None


TRIM_STEPS = [_drop_flag, _shrink_services, _shrink_top_flows, _shrink_evidence]


def fit_to_context(model: str, digest: dict) -> tuple[dict, dict]:
    """Count the prompt with a one-token request and trim the digest until prompt + reply fit.

    Returns the digest to send and the check's figures. The check is the request that
    loads the model and reads the prompt cold, so its load and prompt times are the ones
    logged; the real request then finds the prompt cached.
    """
    limit = config.LLM_NUM_CTX - config.LLM_MAX_OUTPUT_TOKENS
    digest = json.loads(json.dumps(digest))  # never change the caller's copy
    started = time.perf_counter()
    first = _chat(_body(model, digest, 1))
    tokens, trimmed = first.get("prompt_eval_count", 0), []
    steps = iter(TRIM_STEPS)
    step = next(steps)
    while tokens > limit:
        note = step(digest)
        if note is None:
            step = next(steps, None)
            if step is None:
                break  # nothing left to trim: the run will be marked truncated
            continue
        trimmed.append(note)
        tokens = _chat(_body(model, digest, 1)).get("prompt_eval_count", 0)
    if trimmed:
        digest["trimmed_for_context"] = _summarise(trimmed)
    check = {
        "budget_seconds": round(time.perf_counter() - started, 2),
        "untrimmed_prompt_tokens": first.get("prompt_eval_count", 0),
        "load_seconds": round(first.get("load_duration", 0) / 1e9, 2),
        "prompt_seconds": round(first.get("prompt_eval_duration", 0) / 1e9, 2),
        "trimmed": "; ".join(_summarise(trimmed)),
    }
    return digest, check


def _summarise(notes: list[str]) -> list[str]:
    """['dropped one X flag', 'dropped one X flag'] -> ['dropped 2 X flags']."""
    counts: dict[str, int] = {}
    for n in notes:
        counts[n] = counts.get(n, 0) + 1
    out = []
    for n, c in counts.items():
        if c > 1 and n.startswith("dropped one "):
            out.append(f"dropped {c} {n.removeprefix('dropped one ')}s")
        else:
            out.append(n)
    return out


def explain(digest_path: Path, model: str) -> dict:
    _unload_others(model)
    with ResourceSampler() as sampler:
        started = time.perf_counter()
        digest, check = fit_to_context(model, json.loads(digest_path.read_text()))
        request = _body(model, digest, config.LLM_MAX_OUTPUT_TOKENS)
        data = _chat(request)  # drops "think" from request if the model rejects it
        wall = time.perf_counter() - started
    loaded = _loaded_model(model)

    ns = 1e9
    output_tokens = data.get("eval_count", 0)
    output_seconds = data.get("eval_duration", 0) / ns
    size, vram = loaded.get("size", 0), loaded.get("size_vram", 0)
    prompt_tokens = data.get("prompt_eval_count", 0)
    metrics = {
        "run_at": datetime.now().isoformat(timespec="seconds"),
        "digest": digest_path.name,
        "model": model,
        "prompt_tokens": prompt_tokens,
        "output_tokens": output_tokens,
        # From the budget check, which loads the model and reads the prompt cold.
        "load_seconds": check["load_seconds"],
        "prompt_seconds": check["prompt_seconds"],
        "output_seconds": round(output_seconds, 2),
        "total_seconds": round(wall, 2),
        "tokens_per_second": round(output_tokens / output_seconds, 1) if output_seconds else 0,
        "model_bytes": size,
        "vram_bytes": vram,
        "gpu_percent": round(100 * vram / size) if size else 0,
        "context_length": loaded.get("context_length", config.LLM_NUM_CTX),
        # Ollama silently drops the start of a prompt that overflows the context, and a
        # reply that hits the output cap is cut mid-sentence. Either makes the run unusable.
        "truncated": (prompt_tokens + output_tokens >= config.LLM_NUM_CTX
                      or data.get("done_reason") == "length"),
        "budget_seconds": check["budget_seconds"],
        "untrimmed_prompt_tokens": check["untrimmed_prompt_tokens"],
        "trimmed": check["trimmed"],
        # Whole-card and whole-system figures from nvidia-smi and /proc/meminfo.
        **sampler.summary(),
    }
    return {"metrics": metrics, "explanation": data["message"]["content"].strip(), "request": request}


def output_path(digest_path: Path, model: str) -> Path:
    stem = digest_path.stem.removeprefix("digest_")
    return config.OUTPUT_DIR / f"explain_{stem}_{model.replace(':', '-').replace('/', '-')}.json"


def save(result: dict, digest_path: Path) -> Path:
    m = result["metrics"]
    stem = digest_path.stem.removeprefix("digest_")
    out = output_path(digest_path, m["model"]).with_suffix(".md")
    out.write_text(result["explanation"] + "\n")
    out.with_suffix(".json").write_text(json.dumps(
        {"metrics": m, "explanation": result["explanation"]}, indent=2))

    append_csv(config.LOGS_DIR / "llm_runs.csv", CSV_FIELDS, m)
    run_record.record(result, stem)
    return out


def append_csv(log: Path, fields: list[str], row: dict) -> None:
    """Append a row. A log written before new columns were added is rewritten with them, blank."""
    log.parent.mkdir(exist_ok=True)
    if log.exists():
        with log.open(newline="") as f:
            reader = csv.DictReader(f)
            if reader.fieldnames != fields:
                old = list(reader)
                with log.open("w", newline="") as out:
                    writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
                    writer.writeheader()
                    writer.writerows(old)
    new = not log.exists()
    with log.open("a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        if new:
            writer.writeheader()
        writer.writerow(row)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("digest", nargs="?", type=Path)
    parser.add_argument("--model", action="append", help="Ollama tag; repeat for several")
    args = parser.parse_args()
    digest_path = args.digest or newest_digest()

    for model in args.model or config.LLM_MODELS:
        result = explain(digest_path, model)
        m = result["metrics"]
        out = save(result, digest_path)
        warn = "  ** TRUNCATED: prompt overflowed the context or reply hit the cap **" if m["truncated"] else ""
        print(f"{model}: {m['prompt_tokens']} in / {m['output_tokens']} out, "
              f"{m['tokens_per_second']} tok/s, load {m['load_seconds']}s, total {m['total_seconds']}s, "
              f"{m['vram_bytes'] / 2**30:.1f} GiB VRAM ({m['gpu_percent']}% GPU) -> {out.name}{warn}")
