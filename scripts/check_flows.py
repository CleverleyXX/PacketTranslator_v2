"""Check the flow parser against tshark, conversation by conversation.

The digest totals already match capinfos. This goes one level down: for every TCP and
UDP conversation, the packet and byte counts from parse_pcap must equal what tshark
counts for the same pair of endpoints. tshark is asked for one line per packet and the
grouping is done here, so the check does not depend on tshark's own flow logic.

Usage: python3 scripts/check_flows.py [capture.pcap ...]   (default: newest in captures/)
Exit status is 1 if any capture has a mismatch.
"""
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

from parse_pcap import newest_capture, parse_pcap

FIELDS = ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst", "tcp.srcport", "udp.srcport",
          "tcp.dstport", "udp.dstport", "frame.cap_len"]


def _key(proto: str, a: tuple, b: tuple) -> tuple:
    return (proto, a, b) if a <= b else (proto, b, a)


def tshark_conversations(pcap: Path) -> dict[tuple, list[int]]:
    """{conversation: [packets, bytes]} for TCP and UDP, as tshark dissects them."""
    command = ["tshark", "-r", str(pcap), "-n", "-T", "fields", "-E", "occurrence=f",
               # ICMP errors quote the packet that caused them; those are not conversations.
               "-Y", "(tcp || udp) && !icmp && !icmpv6"]
    for field in FIELDS:
        command += ["-e", field]
    out = subprocess.run(command, capture_output=True, text=True, check=True).stdout
    totals: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    for line in out.splitlines():
        src4, src6, dst4, dst6, tsport, usport, tdport, udport, length = line.split("\t")
        proto = "TCP" if tsport else "UDP"
        key = _key(proto, (src4 or src6, int(tsport or usport)), (dst4 or dst6, int(tdport or udport)))
        totals[key][0] += 1
        totals[key][1] += int(length)
    return totals


def parser_conversations(pcap: Path) -> dict[tuple, list[int]]:
    """The same table from parse_pcap. Flows split by the idle timeout are added back together."""
    flows = parse_pcap(pcap).flows
    flows = flows[flows["proto"].isin(["TCP", "UDP"])]
    totals: dict[tuple, list[int]] = defaultdict(lambda: [0, 0])
    for row in flows.itertuples():
        key = _key(row.proto, (row.src, int(row.sport)), (row.dst, int(row.dport)))
        totals[key][0] += int(row.packets)
        totals[key][1] += int(row.bytes)
    return totals


def check(pcap: Path) -> int:
    ours, theirs = parser_conversations(pcap), tshark_conversations(pcap)
    mismatches = [(key, ours.get(key), theirs.get(key))
                  for key in sorted(set(ours) | set(theirs), key=str)
                  if ours.get(key) != theirs.get(key)]
    print(f"{pcap.name}: {len(theirs)} conversations in tshark, {len(ours)} in the parser, "
          f"{len(mismatches)} mismatched")
    for (proto, a, b), mine, other in mismatches[:10]:
        print(f"  {proto} {a[0]}:{a[1]} <-> {b[0]}:{b[1]}  parser [packets, bytes] = {mine}, tshark = {other}")
    if len(mismatches) > 10:
        print(f"  ... and {len(mismatches) - 10} more")
    return len(mismatches)


if __name__ == "__main__":
    pcaps = [Path(arg) for arg in sys.argv[1:]] or [newest_capture()]
    sys.exit(1 if sum(check(pcap) for pcap in pcaps) else 0)
