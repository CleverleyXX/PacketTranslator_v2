"""Build a blind grading set, and join the finished grades to the models afterwards.

Build:   python3 scripts/blind_set.py build NAME CAPTURE [CAPTURE ...]
Results: python3 scripts/blind_set.py results NAME SHEET.csv

Build writes output/blind_grade_NAME/ (anonymized digests and replies under neutral IDs, the
rubric and a blank sheet) and output/blind_grade_NAME_KEY_do_not_open/ (which model wrote
what). Results refuses to open the key until every row of the sheet is graded, then writes
output/blind_results_NAME.csv, which scripts/graphs.py draws.
"""
import argparse
import csv
import hashlib
import json
import random
import re
import sys
from math import comb

import anonymize
import config
import run_record
import scorecard

ID_PREFIX = "S"
FIELDS = (["id"] + [f for f in scorecard.SHEET_FIELDS if f not in ("capture", "label")]
          + ["error_types"])
NUMERIC = ["A_intrinsic_errors", "B1_unsupported_specifics", "B2_generic_advice",
           "C_flags_explained_correctly", "C_key_evidence_missing", "D_overstated_0_or_1",
           "E_clarity_1_to_5", "F_next_steps_useful_1_to_5"]
ERROR_TYPES = ["wrong_figure", "gigabytes", "ranking", "flag_count", "flag_misdescribed",
               "reversed", "total_as_sent_or_packets", "other"]
INTRO = """# Blind grading instructions

Each ID is one explanation and the digest it was written from. The order is random. Which model wrote each one is hidden.

- Grade each ID only against its own digest. Do not guess which model wrote it.
- Do not open the key folder, `output/explain_*`, `runs/`, or any earlier grading sheet or results document.
- Save a copy of the sheet under your own name. Finish every row before the key is opened.
- In `error_types`, list one tag per section A error, separated by `;`: """ + ", ".join(f"`{t}`" for t in ERROR_TYPES) + """.
- Addresses and site names were replaced with stand-ins. Do not count the stand-ins as errors.

"""


def folders(name: str):
    base = config.OUTPUT_DIR / f"blind_grade_{name}"
    return base, base.with_name(base.name + "_KEY_do_not_open")


def names_in_prose(text: str, digest: dict) -> list[str]:
    """Site names written as ordinary words ('Spotify', 'Fedora Project'), which the
    anonymizer does not replace because it matches full domain names."""
    squeezed = re.sub(r"[\s-]", "", text).lower()
    words = {d["domain"].split(".")[-2] for d in digest.get("top_domains", []) if "." in d["domain"]}
    return sorted(w for w in words if len(w) > 3 and w.lower() in squeezed)


def digest_as_sent(saved: dict, on_disk: dict) -> dict:
    """The digest this reply was written from, which may have been trimmed to fit the context."""
    return run_record.sent_digest(saved["metrics"]) or on_disk


def build(name: str, captures: list[str]) -> None:
    folder, key_folder = folders(name)
    if folder.exists() or key_folder.exists():
        sys.exit(f"{folder.name} already exists. Nothing was changed.")
    items = []
    for capture in captures:
        digest = json.loads((config.OUTPUT_DIR / f"digest_{capture}.json").read_text())
        for path in sorted(config.OUTPUT_DIR.glob(f"explain_{capture}_*.json")):
            saved = json.loads(path.read_text())
            items.append((capture, digest_as_sent(saved, digest), saved))
    if not items:
        sys.exit("No explanations found for those captures.")
    sizes = {}
    for _, _, saved in items:
        sizes[saved["metrics"]["model"]] = sizes.get(saved["metrics"]["model"], 0) + 1
    if len(set(sizes.values())) > 1:
        print("  The models do not have the same number of replies: some explanations are missing.")
    random.SystemRandom().shuffle(items)
    anon = anonymize.load()
    for _, digest, _ in items:
        anon.learn_names(digest)

    folder.mkdir()
    key_folder.mkdir()
    key, sheet = [], []
    for i, (capture, digest, saved) in enumerate(items, 1):
        id_ = f"{ID_PREFIX}{i:02d}"
        hidden = anon.value({k: v for k, v in digest.items() if k != "source_pcap"})
        # Trailing spaces are a habit of one model, so they are stripped.
        text = "\n".join(line.rstrip() for line in anon.text(saved["explanation"]).strip().splitlines()) + "\n"
        (folder / f"{id_}_digest.json").write_text(json.dumps(hidden, indent=2) + "\n")
        (folder / f"{id_}_explanation.md").write_text(text)
        left = sorted(set(anonymize.leftover_names(text)) | set(names_in_prose(text, digest)))
        if left:
            print(f"  {id_}: real names left in the reply: {', '.join(left)}")
        if re.search(r"qwen|phi-?4|alibaba", text, re.I):
            print(f"  {id_}: the reply mentions a model name")
        key.append({"id": id_, "capture": capture, "model": saved["metrics"]["model"],
                    "reply_sha256": hashlib.sha256(saved["explanation"].encode()).hexdigest()})
        sheet.append({"id": id_, "flags_in_digest": len(digest["flags"])})
    for path, fields, rows in ((key_folder / "key.csv", list(key[0]), key),
                               (folder / "grading_sheet_BLANK.csv", FIELDS, sheet)):
        with path.open("w", newline="") as f:
            writer = csv.DictWriter(f, fields)
            writer.writeheader()
            writer.writerows(rows)
    anonymize.save(anon)  # so a later run never gives the same stand-in to another name
    (key_folder / "mapping.json").write_text(json.dumps(anon.mapping(), indent=2))
    guide = (config.OUTPUT_DIR.parent / "docs" / "scorecard.md").read_text()
    rubric = guide[guide.index("### A. Intrinsic"):guide.index("## Comparing the models")]
    (folder / "RUBRIC.md").write_text(INTRO + rubric)
    print(f"{len(items)} replies -> {folder}")


def fisher(a: int, b: int, n: int, m: int | None = None) -> float:
    """Two-sided Fisher's exact test for a of n against b of m (m = n when not given)."""
    m = n if m is None else m
    total = a + b
    chance = [comb(n, k) * comb(m, total - k) / comb(n + m, total)
              for k in range(max(0, total - m), min(n, total) + 1)]
    seen = comb(n, a) * comb(m, b) / comb(n + m, total)
    return min(1.0, sum(p for p in chance if p <= seen * (1 + 1e-9)))


def results(name: str, sheet: str) -> None:
    _, key_folder = folders(name)
    with open(sheet, newline="") as f:
        grades = {r["id"]: r for r in csv.DictReader(f)}
    unfinished = [i for i, r in grades.items() if any(not r[c].strip() for c in NUMERIC)]
    if unfinished:
        sys.exit(f"Not graded yet: {', '.join(unfinished)}. The key was not opened.")
    with (key_folder / "key.csv").open(newline="") as f:
        key = {r["id"]: r for r in csv.DictReader(f)}
    if set(key) != set(grades):
        sys.exit("The sheet and the key do not list the same IDs.")
    out = config.OUTPUT_DIR / f"blind_results_{name}.csv"
    rows = [{"id": i, "capture": key[i]["capture"], "model": key[i]["model"],
             **{c: v for c, v in r.items() if c != "id"}} for i, r in sorted(grades.items())]
    with out.open("w", newline="") as f:
        writer = csv.DictWriter(f, list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)

    models = sorted({r["model"] for r in rows}, reverse=True)
    for m in models:
        mine = [r for r in rows if r["model"] == m]
        total = {c: sum(int(r[c]) for r in mine) for c in ["flags_in_digest", *NUMERIC]}
        print(f"\n{m}: {len(mine)} replies")
        print(f"  flags explained correctly {total['C_flags_explained_correctly']} of {total['flags_in_digest']}")
        print(f"  replies with an error     {sum(int(r['A_intrinsic_errors']) > 0 for r in mine)}")
        for c in NUMERIC:
            print(f"  {c:<28} total {total[c]:>3}   mean {total[c] / len(mine):.2f}")
    if len(models) == 2:
        print("\nReplies with each error type, and Fisher's exact p (exploratory)")
        groups = [[r for r in rows if r["model"] == m] for m in models]
        n, n2 = map(len, groups)
        tests = [("any error", lambda r: int(r["A_intrinsic_errors"]) > 0)]
        tests += [(t, lambda r, t=t: t in re.split(r"[;\s]+", r["error_types"])) for t in ERROR_TYPES]
        for label, has in tests:
            a, b = (sum(map(has, g)) for g in groups)
            print(f"  {label:<26} {models[0]} {a:>2}   {models[1]} {b:>2}   p = {fisher(a, b, n, n2):.3f}")
    print(f"\n-> {out}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="action", required=True)
    b = sub.add_parser("build")
    b.add_argument("name")
    b.add_argument("captures", nargs="+", help="capture names without .pcap")
    r = sub.add_parser("results")
    r.add_argument("name")
    r.add_argument("sheet")
    args = parser.parse_args()
    build(args.name, args.captures) if args.action == "build" else results(args.name, args.sheet)
