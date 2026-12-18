"""Write a made-up capture in which every flag rule should fire exactly as listed.

Real home traffic has so far produced one low-severity flag per capture, which says
little about the rules or about how a model explains several findings at once. This
capture has a known answer: EXPECTED_FLAGS below. The tests check the rules against
it, and it gives the models a digest with medium-severity flags to explain.

All addresses are private or reserved-for-documentation ranges, so nothing here
describes a real network.

Usage: python3 scripts/make_synthetic_capture.py [out.pcap]
       (default: captures/synthetic_flags.pcap)
"""
import socket
import sys
from pathlib import Path

import dpkt

import config

BASE_TS = 1793563200.0   # fixed start time, so every run writes the same file
ROUTER = "192.168.50.1"
# Settings the expected results assume. Tests apply these before running the rules.
ALLOWED_DNS_RESOLVERS = [ROUTER]

# (rule, severity, source address) for every flag the capture should raise.
EXPECTED_FLAGS = [
    ("plaintext_protocol", "medium", "192.168.50.20"),      # Telnet to a local device
    ("plaintext_protocol", "low", "192.168.50.10"),         # HTTP to an internet host
    ("unusual_port", "low", "192.168.50.20"),               # TCP 4444 to an internet host
    ("unexpected_dns_resolver", "medium", "192.168.50.21"), # DNS to an outside server
    ("port_scan", "medium", "192.168.50.66"),               # 40 ports on the router in 20 s
    ("local_sweep", "medium", "192.168.50.66"),             # 15 local hosts in 30 s
    ("internet_fan_out", "low", "192.168.50.77"),           # 70 internet hosts in 35 s
]
# Present in the capture and expected to raise nothing: 192.168.50.88 tries 20 ports
# on the router, but spread over 20 minutes.
SLOW_SCANNER = "192.168.50.88"


def _frame(src: str, dst: str, l4) -> bytes:
    if isinstance(l4, dpkt.udp.UDP):
        l4.ulen = len(l4)  # dpkt leaves it at 8 (header only); Zeek and Wireshark check it
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), data=l4,
                    p=dpkt.ip.IP_PROTO_TCP if isinstance(l4, dpkt.tcp.TCP) else dpkt.ip.IP_PROTO_UDP)
    ip.len = len(ip)
    return bytes(dpkt.ethernet.Ethernet(src=b"\x02\x00\x00\x00\x00\x01", dst=b"\x02\x00\x00\x00\x00\x02",
                                        type=dpkt.ethernet.ETH_TYPE_IP, data=ip))


def build_packets() -> list[tuple[float, bytes]]:
    packets: list[tuple[float, bytes]] = []
    next_sport = iter(range(40000, 60000))

    def tcp(t: float, src: str, dst: str, dport: int, answered: bool = True, payload: bytes = b"") -> None:
        sport = next(next_sport)
        syn = dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_SYN, seq=1)
        packets.append((BASE_TS + t, _frame(src, dst, syn)))
        if not answered:
            return
        synack = dpkt.tcp.TCP(sport=dport, dport=sport, flags=dpkt.tcp.TH_SYN | dpkt.tcp.TH_ACK, seq=1, ack=2)
        packets.append((BASE_TS + t + 0.01, _frame(dst, src, synack)))
        data = dpkt.tcp.TCP(sport=sport, dport=dport, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
                            seq=2, ack=2, data=payload or b"x" * 200)
        packets.append((BASE_TS + t + 0.02, _frame(src, dst, data)))
        reply = dpkt.tcp.TCP(sport=dport, dport=sport, flags=dpkt.tcp.TH_ACK | dpkt.tcp.TH_PUSH,
                             seq=2, ack=2 + len(data.data), data=b"y" * 600)
        packets.append((BASE_TS + t + 0.03, _frame(dst, src, reply)))

    def dns(t: float, src: str, server: str, name: str) -> None:
        sport = next(next_sport)
        query = dpkt.dns.DNS(id=sport, qd=[dpkt.dns.DNS.Q(name=name)])
        packets.append((BASE_TS + t, _frame(src, server, dpkt.udp.UDP(sport=sport, dport=53, data=bytes(query)))))
        answer = dpkt.dns.DNS(id=sport, qr=dpkt.dns.DNS_R, qd=[dpkt.dns.DNS.Q(name=name)])
        packets.append((BASE_TS + t + 0.02, _frame(server, src, dpkt.udp.UDP(sport=53, dport=sport, data=bytes(answer)))))

    # Ordinary background: lookups through the router and HTTPS to a few sites.
    for i in range(12):
        dns(5 + i * 20, "192.168.50.10", ROUTER, f"site{i % 4}.example")
        tcp(6 + i * 20, "192.168.50.10", f"198.51.100.{10 + i % 4}", 443)

    tcp(30, "192.168.50.20", "192.168.50.30", 23)                     # Telnet
    tcp(40, "192.168.50.10", "203.0.113.80", 80)                      # HTTP
    tcp(50, "192.168.50.20", "203.0.113.9", 4444)                     # unusual port
    dns(60, "192.168.50.21", "203.0.113.53", "lookup.example")        # outside resolver
    for i in range(40):                                               # port scan
        tcp(100 + i * 0.5, "192.168.50.66", ROUTER, 1000 + i, answered=False)
    for i in range(15):                                               # local sweep
        tcp(300 + i * 2, "192.168.50.66", f"192.168.50.{100 + i}", 445, answered=False)
    for i in range(70):                                               # internet fan-out
        tcp(200 + i * 0.5, "192.168.50.77", f"198.51.100.{100 + i}", 443)
    for i in range(20):                                               # slow scan, no flag
        tcp(10 + i * 60, SLOW_SCANNER, ROUTER, 2000 + i, answered=False)

    return sorted(packets, key=lambda p: p[0])


def write_capture(path: Path) -> int:
    packets = build_packets()
    with open(path, "wb") as f:
        writer = dpkt.pcap.Writer(f)
        for ts, frame in packets:
            writer.writepkt(frame, ts=ts)
    return len(packets)


if __name__ == "__main__":
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else config.CAPTURES_DIR / "synthetic_flags.pcap"
    out.parent.mkdir(exist_ok=True)
    print(f"{write_capture(out)} packets -> {out}")
    print(f"Expected flags assume ALLOWED_DNS_RESOLVERS = {ALLOWED_DNS_RESOLVERS}")
