"""Score the models' explanations against the digests they were written from.

Two parts, described in docs/scorecard.md:

1. Automatic checks, written to output/scorecard_auto.csv. They cover what code can
   decide: structure, whether each flag's Wireshark filter was copied exactly, addresses
   that are not in the digest, and numbers that are not in the digest.
2. A blank grading sheet for a person, written with --sheet NAME. Explanations are
   copied to output/blind/ under the labels A and B so the grader cannot tell which
   model wrote which. The key is output/blind/key.csv. The copies, and the digest each
   one was written from, are anonymized (see anonymize.py) because graders may be
   outside the household.

A number listed as "unsupported" is a prompt to look, not a verdict. A model may round
or add two figures correctly, and the reverse also happens: a figure can be in the
digest and still be attached to the wrong thing.

Usage: python3 scripts/scorecard.py [--sheet NAME]
"""
import argparse
import csv
import json
import random
import re
import sys

import anonymize
import config
import run_record

HEADINGS = ["## Summary", "## Main activity", "## Flags", "## What to check"]
IPV4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
CLOCK_TIME = re.compile(r"^\d{1,2}:\d{2}(?::\d{2})?$")  # 8:14:46 is a time, not an address
NUMBER = re.compile(r"(?<![\w.:/])\d[\d,]*(?:\.\d+)?(?![\w:/]|\.\d)")
SCALES = {"thousand": 1e3, "million": 1e6, "billion": 1e9, "kb": 1e3, "mb": 1e6, "gb": 1e9,
          "kilobytes": 1e3, "megabytes": 1e6, "gigabytes": 1e9}

AUTO_FIELDS = ["capture", "model", "words", "truncated", "headings_ok", "flags_in_digest",
               "filters_copied_exactly", "addresses_not_in_digest", "numbers_checked",
               "numbers_unsupported", "unsupported_list"]
SHEET_FIELDS = ["capture", "label", "flags_in_digest",
                "A_intrinsic_errors", "A_notes",
                "B1_unsupported_specifics", "B2_generic_advice", "B_notes",
                "C_flags_explained_correctly", "C_key_evidence_missing",
                "D_overstated_0_or_1",
                "E_clarity_1_to_5", "F_next_steps_useful_1_to_5", "comments"]


def _digest_numbers(node, found: set[float]) -> None:
    """Every number in the digest, including ones inside text such as reasons and timestamps."""
    if isinstance(node, dict):
        for value in node.values():
            _digest_numbers(value, found)
        found.add(float(len(node)))
    elif isinstance(node, list):
        for value in node:
            _digest_numbers(value, found)
        found.add(float(len(node)))
    elif isinstance(node, bool) or node is None:
        return
    elif isinstance(node, (int, float)):
        found.add(float(node))
    elif isinstance(node, str):
        for text in re.findall(r"\d+(?:\.\d+)?", node):
            found.add(float(text))


def _supported(raw: str, scale: float | None, known: set[float]) -> bool:
    """True if a digest figure equals the number or rounds (up, down or off) to it."""
    value = float(raw.replace(",", ""))
    decimals = len(raw.split(".")[1]) if "." in raw else 0
    if scale:  # "26.1 million" or "671 million": allow one unit of the last digit written
        return any(abs(k / scale - value) < 10 ** -decimals for k in known)
    if value in known or (value <= 12 and value + 12 in known):  # 7 PM for 19:00
        return True
    digits = raw.replace(",", "")
    zeros = len(digits) - len(digits.rstrip("0")) if not decimals else 0
    if zeros >= 2:  # "995,000" written for 994,702
        return any(abs(k - value) < 10 ** zeros for k in known)
    return any(round(k) == value or round(k, 1) == value for k in known)


def check_numbers(text: str, digest: dict) -> tuple[int, list[str]]:
    known: set[float] = {float(config.FLAG_WINDOW_SECONDS)}
    _digest_numbers(digest, known)
    # Addresses and filters are checked separately, and their digits are not quantities.
    stripped = IPV6.sub(" ", IPV4.sub(" ", re.sub(r"`[^`]*`", " ", text)))
    stripped = re.sub(r"^\s*\d+\.\s", " ", stripped, flags=re.M)   # list numbering
    checked, unsupported = 0, []
    for match in NUMBER.finditer(stripped):
        raw = match.group().rstrip(",")
        value = float(raw.replace(",", ""))
        if value < 10 and "." not in raw:
            continue  # small counts are written out or trivially derived
        following = stripped[match.end():match.end() + 12].strip().lower().split(" ")[0].strip(".,)")
        checked += 1
        if not _supported(raw, SCALES.get(following), known):
            unsupported.append(raw + (f" {following}" if following in SCALES else ""))
    return checked, unsupported


def auto_row(explanation_path) -> dict | None:
    saved = json.loads(explanation_path.read_text())
    metrics, text = saved["metrics"], saved["explanation"]
    digest_path = config.OUTPUT_DIR / metrics["digest"]
    if not digest_path.exists():
        return None
    # Score against what the model was given, which may have been trimmed to fit the context.
    digest = run_record.sent_digest(metrics) or json.loads(digest_path.read_text())
    digest_text = json.dumps(digest, ensure_ascii=False)

    positions = [text.find(h) for h in HEADINGS]
    # An address can end a phrase with a colon ("SNMP to fe80::1:"); that colon is not part of it.
    addresses = set(IPV4.findall(text)) | {a if a.endswith("::") else a.rstrip(":")
                                           for a in IPV6.findall(text) if not CLOCK_TIME.match(a)}
    checked, unsupported = check_numbers(text, digest)
    return {
        "capture": digest["source_pcap"],
        "model": metrics["model"],
        "words": len(text.split()),
        "truncated": metrics["truncated"],
        "headings_ok": all(p >= 0 for p in positions) and positions == sorted(positions),
        "flags_in_digest": len(digest["flags"]),
        "filters_copied_exactly": sum(f["wireshark_filter"] in text for f in digest["flags"]),
        "addresses_not_in_digest": " ".join(sorted(a for a in addresses if a not in digest_text)),
        "numbers_checked": checked,
        "numbers_unsupported": len(unsupported),
        "unsupported_list": " | ".join(unsupported),
    }


def write_sheet(name: str, explanations: list) -> None:
    sheet = config.OUTPUT_DIR / f"grading_sheet_{name}.csv"
    if sheet.exists():
        sys.exit(f"{sheet} already exists. Pick another name so no grades are overwritten.")
    blind = config.OUTPUT_DIR / "blind"
    blind.mkdir(exist_ok=True)
    by_capture: dict[str, list] = {}
    for path in explanations:
        saved = json.loads(path.read_text())
        by_capture.setdefault(saved["metrics"]["digest"], []).append(saved)

    # Labels and copies already given to a grader are never changed, only added to.
    key_path = blind / "key.csv"
    key_rows = []
    if key_path.exists():
        with key_path.open(newline="") as f:
            key_rows = list(csv.DictReader(f))
    labels = {(r["capture"], r["model"]): r["label"] for r in key_rows}

    anon = anonymize.load()
    sheet_rows, warnings = [], []
    for digest_name, saved_list in sorted(by_capture.items()):
        digest_path = config.OUTPUT_DIR / digest_name
        if not digest_path.exists():
            continue
        capture = digest_name.removeprefix("digest_").removesuffix(".json")
        on_disk = json.loads(digest_path.read_text())
        sent = [run_record.sent_digest(s["metrics"]) or on_disk for s in saved_list]
        if any(d != sent[0] for d in sent):
            warnings.append(f"{capture}: left out, its models were given different digests. Use blind_set.py build")
            continue
        digest = sent[0]
        anon.learn_names(digest)
        hidden, digest_copy = anon.value(digest), blind / f"{capture}_digest.json"
        if not digest_copy.exists():
            digest_copy.write_text(json.dumps(hidden, indent=2))
        elif json.loads(digest_copy.read_text()) != hidden:
            warnings.append(f"{capture}: the digest changed since it was first graded, the earlier copy is kept")
        # Seeded by the capture name: the same capture always gets the same labels,
        # so several graders can be compared, but the order differs between captures.
        random.Random(capture).shuffle(saved_list := sorted(saved_list, key=lambda s: s["metrics"]["model"]))
        free = [x for x in "ABCDEFGH" if x not in [v for (c, _), v in labels.items() if c == capture]]
        for saved in saved_list:
            model = saved["metrics"]["model"]
            if (capture, model) not in labels:
                labels[(capture, model)] = free.pop(0)
                key_rows.append({"capture": capture, "label": labels[(capture, model)], "model": model})
        for label, saved in sorted((labels[(capture, s["metrics"]["model"])], s) for s in saved_list):
            text = anon.text(saved["explanation"])
            copy = blind / f"{capture}_{label}.md"
            if not copy.exists():
                copy.write_text(text + "\n")
            elif copy.read_text() != text + "\n":
                warnings.append(f"{copy.name}: the reply changed since it was first graded, the earlier copy is kept")
            warnings += [f"{capture}_{label}.md: unrecognised name '{n}'" for n in anonymize.leftover_names(text)]
            sheet_rows.append({"capture": capture, "label": label,
                               "flags_in_digest": len(json.loads(digest_copy.read_text())["flags"])})

    with key_path.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["capture", "label", "model"])
        writer.writeheader()
        writer.writerows(key_rows)
    with sheet.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=SHEET_FIELDS)
        writer.writeheader()
        writer.writerows(sheet_rows)
    print(f"{len(sheet_rows)} explanations to grade -> {sheet}")
    anonymize.save(anon)
    print(f"Blind copies and key.csv -> {blind}  (do not show key.csv to graders)")
    print(f"Copies are anonymized; the key to undo that is {anonymize.MAPPING_FILE} (keep private)")
    for w in warnings:
        print("  CHECK", w)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--sheet", metavar="NAME", help="also write a blank grading sheet for this grader")
    args = parser.parse_args()

    explanations = sorted(config.OUTPUT_DIR.glob("explain_*.json"))
    rows = [row for row in map(auto_row, explanations) if row]
    out = config.OUTPUT_DIR / "scorecard_auto.csv"
    with out.open("w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=AUTO_FIELDS)
        writer.writeheader()
        writer.writerows(rows)
    for row in rows:
        print(f"{row['capture']:<34} {row['model']:<10} filters {row['filters_copied_exactly']}/{row['flags_in_digest']}  "
              f"unsupported numbers {row['numbers_unsupported']}/{row['numbers_checked']}"
              + (f"  [{row['unsupported_list']}]" if row["unsupported_list"] else "")
              + (f"  unknown addresses: {row['addresses_not_in_digest']}" if row["addresses_not_in_digest"] else "")
              + ("" if row["headings_ok"] else "  HEADINGS WRONG"))
    print(f"-> {out}")
    if args.sheet:
        write_sheet(args.sheet, explanations)
