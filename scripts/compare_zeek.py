"""Run Zeek on a capture and compare it with this project's parser and with tshark.

Answers three questions for the report: do the tools agree on the conversations in a
capture, how long does each take, and what does Zeek record that the parser does not?

Usage: python3 scripts/compare_zeek.py [capture.pcap ...]   (default: newest in captures/)
"""
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from pathlib import Path

from check_flows import _key, parser_conversations, tshark_conversations
from parse_pcap import newest_capture


def _read_zeek_log(path: Path) -> list[dict]:
    fields: list[str] = []
    rows = []
    for line in path.read_text().splitlines():
        if line.startswith("#fields"):
            fields = line.split("\t")[1:]
        elif line and not line.startswith("#"):
            rows.append(dict(zip(fields, line.split("\t"))))
    return rows


def zeek_run(pcap: Path) -> tuple[dict[tuple, int], dict[str, int], float]:
    """Returns ({conversation: packets}, {log name: rows}, seconds)."""
    with tempfile.TemporaryDirectory() as tmp:
        started = time.perf_counter()
        # -C: accept bad checksums, which captures taken on the sending machine always have.
        subprocess.run(["zeek", "-C", "-r", str(pcap.resolve())], cwd=tmp,
                       capture_output=True, text=True, check=True)
        seconds = time.perf_counter() - started
        logs = {log.stem: len(_read_zeek_log(log)) for log in sorted(Path(tmp).glob("*.log"))}
        packets: dict[tuple, int] = defaultdict(int)
        for row in _read_zeek_log(Path(tmp) / "conn.log") if "conn" in logs else []:
            if row["proto"] not in ("tcp", "udp"):
                continue
            key = _key(row["proto"].upper(), (row["id.orig_h"], int(row["id.orig_p"])),
                       (row["id.resp_h"], int(row["id.resp_p"])))
            packets[key] += int(row["orig_pkts"]) + int(row["resp_pkts"])
    return packets, logs, seconds


def compare(pcap: Path) -> None:
    started = time.perf_counter()
    ours = {key: value[0] for key, value in parser_conversations(pcap).items()}
    parser_seconds = time.perf_counter() - started
    started = time.perf_counter()
    tshark = {key: value[0] for key, value in tshark_conversations(pcap).items()}
    tshark_seconds = time.perf_counter() - started
    zeek, logs, zeek_seconds = zeek_run(pcap)

    def agreement(other: dict) -> str:
        same = sum(1 for key in ours if other.get(key) == ours[key])
        return f"{same} of {len(ours)} parser conversations have the same packet count"

    print(f"\n{pcap.name}")
    print(f"  conversations (TCP+UDP): parser {len(ours)}, tshark {len(tshark)}, Zeek {len(zeek)}")
    print(f"  packets in them:         parser {sum(ours.values())}, tshark {sum(tshark.values())}, "
          f"Zeek {sum(zeek.values())}")
    print(f"  parser vs tshark: {agreement(tshark)}")
    print(f"  parser vs Zeek:   {agreement(zeek)}")
    only_ours, only_zeek = set(ours) - set(zeek), set(zeek) - set(ours)
    for label, keys in (("parser only", only_ours), ("Zeek only", only_zeek)):
        for proto, a, b in sorted(keys, key=str)[:5]:
            print(f"    {label}: {proto} {a[0]}:{a[1]} <-> {b[0]}:{b[1]}")
    print(f"  seconds: parser {parser_seconds:.2f}, tshark {tshark_seconds:.2f}, Zeek {zeek_seconds:.2f}")
    print("  Zeek logs (rows): " + ", ".join(f"{name} {rows}" for name, rows in logs.items()))


if __name__ == "__main__":
    for pcap in [Path(arg) for arg in sys.argv[1:]] or [newest_capture()]:
        compare(pcap)
