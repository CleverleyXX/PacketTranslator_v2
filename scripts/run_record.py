"""Keep the exact input of every LLM run, so a person can check the reply against it.

Each run gets its own folder, which is never overwritten:

    runs/<capture>/<date>_<time>_<model>/
        1_instructions.md   the system prompt
        2_digest.json       the digest as sent, after any trimming, indented for reading
        3_explanation.md    the model's reply
        request.json        the exact request sent to Ollama
        run.json            measurements, prompt hash, and the model's own Ollama settings

runs/index.csv lists every run. Two runs with the same prompt_sha256 were given
exactly the same instructions and digest, whichever model they went to.

The digests are real, not anonymized, so runs/ is gitignored. Do not share it.
"""
import csv
import hashlib
import json
from pathlib import Path

import requests

import config

INDEX_FIELDS = ["run_at", "capture", "model", "prompt_sha256", "trimmed", "truncated", "folder"]
DIGEST_PREFIX = "Traffic digest:\n"


def prompt_hash(request: dict) -> str:
    """Fingerprint of the messages alone: not the model name or the options."""
    return hashlib.sha256(json.dumps(request["messages"], sort_keys=True).encode()).hexdigest()


def run_folder(metrics: dict, capture: str) -> Path:
    tag = metrics["model"].replace(":", "-").replace("/", "-")
    stamp = metrics["run_at"].replace("T", "_").replace(":", "")
    return config.RUNS_DIR / capture / f"{stamp}_{tag}"


def sent_digest(metrics: dict) -> dict | None:
    """The digest exactly as the model received it, or None for runs older than runs/."""
    capture = metrics["digest"].removeprefix("digest_").removesuffix(".json")
    path = run_folder(metrics, capture) / "2_digest.json"
    return json.loads(path.read_text()) if path.exists() else None


def _ollama_details(model: str) -> dict:
    """What Ollama adds on its side: version, model build, default parameters and template."""
    try:
        show = requests.post(f"{config.OLLAMA_URL}/api/show", json={"model": model}, timeout=10).json()
        tags = requests.get(f"{config.OLLAMA_URL}/api/tags", timeout=10).json().get("models", [])
        version = requests.get(f"{config.OLLAMA_URL}/api/version", timeout=10).json().get("version")
    except requests.RequestException as exc:
        return {"error": f"Ollama details not available: {exc}"}
    return {"version": version,
            "model_digest": next((m["digest"] for m in tags if m["name"] == model), None),
            "default_parameters": show.get("parameters", ""),
            "template": show.get("template", "")}


def record(result: dict, capture: str) -> Path:
    """Write the run's folder and its line in runs/index.csv. Returns the folder."""
    request, metrics = result["request"], result["metrics"]
    base = run_folder(metrics, capture)
    folder, n = base, 2
    while folder.exists():
        folder, n = base.with_name(f"{base.name}_{n}"), n + 1
    folder.mkdir(parents=True)

    system, user = (m["content"] for m in request["messages"])
    digest = json.loads(user.removeprefix(DIGEST_PREFIX))
    sha = prompt_hash(request)
    (folder / "1_instructions.md").write_text(system)
    (folder / "2_digest.json").write_text(json.dumps(digest, indent=2))
    (folder / "3_explanation.md").write_text(result["explanation"] + "\n")
    (folder / "request.json").write_text(json.dumps(request, indent=2))
    (folder / "run.json").write_text(json.dumps(
        {"prompt_sha256": sha, "metrics": metrics, "ollama": _ollama_details(metrics["model"])}, indent=2))

    index = config.RUNS_DIR / "index.csv"
    new = not index.exists()
    with index.open("a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=INDEX_FIELDS)
        if new:
            writer.writeheader()
        writer.writerow({"run_at": metrics["run_at"], "capture": capture, "model": metrics["model"],
                         "prompt_sha256": sha, "trimmed": metrics["trimmed"],
                         "truncated": metrics["truncated"],
                         "folder": str(folder.relative_to(config.RUNS_DIR))})
    return folder
