"""Run the whole pipeline on a capture and log how long each stage took.

Stages: (fetch from the Pi) -> parse -> flags -> digest -> one explanation per model.
Each run appends one row per capture to logs/pipeline_runs.csv.

Usage: python3 scripts/run_pipeline.py [capture.pcap ...] [--fetch] [--new] [--no-llm] [--model TAG]
       No capture named: the newest file in captures/, or with --new every capture
       that still lacks a digest or an explanation. A capture that fails is reported
       and skipped, and the next --new run picks it up again.
"""
import argparse
import csv
import sys
import time
from datetime import datetime
from pathlib import Path

import dpkt
import requests

import config
import explain
import fetch_captures
from digester import build_digest
from flags import detect_flags
from parse_pcap import newest_capture, parse_pcap

LOG_FIELDS = ["run_at", "capture", "packets", "flows", "flags", "fetch_seconds", "parse_seconds",
              "flag_seconds", "digest_seconds", "llm_seconds", "total_seconds", "models"]


def _digest_path(pcap: Path) -> Path:
    return config.OUTPUT_DIR / f"digest_{pcap.stem}.json"


def missing_models(pcap: Path, models: list[str]) -> list[str]:
    return [m for m in models if not explain.output_path(_digest_path(pcap), m).exists()]


def explain_all(digest_path: Path, models: list[str]) -> None:
    for model in models:
        answer = explain.explain(digest_path, model)
        out = explain.save(answer, digest_path)
        m = answer["metrics"]
        note = "  ** TRUNCATED **" if m["truncated"] else ""
        print(f"  {model}: {m['output_tokens']} tokens, {m['tokens_per_second']} tok/s, "
              f"{m['total_seconds']}s, {m['gpu_percent']}% GPU -> {out.name}{note}")


def run(pcap: Path, models: list[str], fetch_seconds: float = 0.0) -> dict:
    t0 = time.perf_counter()
    result = parse_pcap(pcap)
    t1 = time.perf_counter()
    flagged = detect_flags(result.flows)
    t2 = time.perf_counter()
    digest = build_digest(result, flagged)
    config.OUTPUT_DIR.mkdir(exist_ok=True)
    digest_path = _digest_path(pcap)
    digest_path.write_text(digest.to_json())
    t3 = time.perf_counter()

    print(f"{pcap.name}: {digest.total_packets} packets, {digest.total_flows} flows, "
          f"{len(digest.flags)} flags -> {digest_path.name}")
    explain_all(digest_path, models)
    t4 = time.perf_counter()

    row = {
        "run_at": datetime.now().isoformat(timespec="seconds"),
        "capture": pcap.name,
        "packets": digest.total_packets,
        "flows": digest.total_flows,
        "flags": len(digest.flags),
        "fetch_seconds": round(fetch_seconds, 2),
        "parse_seconds": round(t1 - t0, 3),
        "flag_seconds": round(t2 - t1, 3),
        "digest_seconds": round(t3 - t2, 3),
        "llm_seconds": round(t4 - t3, 2),
        "total_seconds": round(fetch_seconds + t4 - t0, 2),
        "models": " ".join(models),
    }
    config.LOGS_DIR.mkdir(exist_ok=True)
    log = config.LOGS_DIR / "pipeline_runs.csv"
    new = not log.exists()
    with log.open("a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=LOG_FIELDS)
        if new:
            writer.writeheader()
        writer.writerow(row)
    print(f"  seconds: parse {row['parse_seconds']}, flags {row['flag_seconds']}, "
          f"digest {row['digest_seconds']}, LLM {row['llm_seconds']}")
    return row


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("captures", nargs="*", type=Path)
    parser.add_argument("--fetch", action="store_true", help="copy finished captures from the Pi first")
    parser.add_argument("--new", action="store_true", help="process every capture without a digest or explanation")
    parser.add_argument("--no-llm", action="store_true", help="stop after the digest")
    parser.add_argument("--model", action="append", help="Ollama tag; repeat for several")
    args = parser.parse_args(argv)

    fetch_seconds = 0.0
    if args.fetch:
        started = time.perf_counter()
        fetch_captures.main()
        fetch_seconds = time.perf_counter() - started

    models = [] if args.no_llm else (args.model or config.LLM_MODELS)
    if args.captures:
        pcaps = args.captures
    elif args.new:
        pcaps = [p for p in sorted(config.CAPTURES_DIR.glob(config.CAPTURE_GLOB))
                 if not _digest_path(p).exists() or missing_models(p, models)]
        if not pcaps:
            print("Nothing new to process.")
    else:
        pcaps = [newest_capture()]

    failed = []
    for i, pcap in enumerate(pcaps):
        try:
            if args.new and not args.captures and _digest_path(pcap).exists():
                # Keep the digest other replies were written from, and fill in what is missing.
                print(f"{pcap.name}: digest exists, adding the missing explanations")
                explain_all(_digest_path(pcap), missing_models(pcap, models))
            else:
                run(pcap, models, fetch_seconds if i == 0 else 0.0)
        except (requests.RequestException, dpkt.Error, OSError, ValueError) as exc:
            failed.append(pcap.name)
            print(f"  FAILED {pcap.name}: {exc}")
    if failed:
        sys.exit(f"{len(failed)} of {len(pcaps)} captures not finished: {', '.join(failed)}")


if __name__ == "__main__":
    main()
