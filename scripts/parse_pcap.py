"""Stage 1: read a pcap and reduce it to one row per flow.

Usage: python3 scripts/parse_pcap.py [capture.pcap]   (default: newest file in captures/)
"""
import socket
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

import dpkt
import pandas as pd

import config

PROTO_NAMES = {
    dpkt.ip.IP_PROTO_ICMP: "ICMP",
    dpkt.ip.IP_PROTO_IGMP: "IGMP",
    dpkt.ip.IP_PROTO_TCP: "TCP",
    dpkt.ip.IP_PROTO_UDP: "UDP",
    dpkt.ip.IP_PROTO_ICMP6: "ICMPv6",
}

# pcap link-layer types we know how to decode
DLT_EN10MB = 1
DLT_RAW = {12, 14, 101}
DLT_LINUX_SLL = 113
DLT_LINUX_SLL2 = 276

FLOW_COLUMNS = [
    "src", "sport", "dst", "dport", "proto", "start", "end", "duration",
    "packets", "bytes", "packets_fwd", "bytes_fwd", "packets_rev", "bytes_rev",
    "service", "host",
]


@dataclass
class ParseResult:
    pcap: str
    flows: pd.DataFrame        # one row per flow, columns = FLOW_COLUMNS
    first_ts: float | None
    last_ts: float | None
    total_packets: int
    total_bytes: int
    protocols: Counter         # packets per protocol, including non-IP (ARP etc.)
    dns_queries: Counter       # names looked up -> times queried


def _ip_str(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


def _decode_link(buf: bytes, datalink: int):
    """Return the layer-3 object for one frame (IP, IP6, ARP, ...) or None."""
    if datalink == DLT_EN10MB:
        return dpkt.ethernet.Ethernet(buf).data
    if datalink == DLT_LINUX_SLL:  # tcpdump -i any
        return dpkt.sll.SLL(buf).data
    if datalink == DLT_LINUX_SLL2 and hasattr(dpkt, "sll2"):
        return dpkt.sll2.SLL2(buf).data
    if datalink in DLT_RAW and buf:
        return dpkt.ip6.IP6(buf) if buf[0] >> 4 == 6 else dpkt.ip.IP(buf)
    return None


def _sni_from_client_hello(data: bytes) -> str | None:
    """Pull the server name out of a (possibly partial) TLS ClientHello."""
    try:
        if data[0] != 0x16 or data[5] != 0x01:  # handshake record, ClientHello
            return None
        pos = 9 + 2 + 32                      # record + handshake headers, version, random
        pos += 1 + data[pos]                  # session id
        pos += 2 + int.from_bytes(data[pos:pos + 2])  # cipher suites
        pos += 1 + data[pos]                  # compression methods
        pos += 2                              # extensions length
        while pos + 4 <= len(data):
            ext_type = int.from_bytes(data[pos:pos + 2])
            ext_len = int.from_bytes(data[pos + 2:pos + 4])
            pos += 4
            if ext_type == 0:                 # server_name
                name_len = int.from_bytes(data[pos + 3:pos + 5])
                name = data[pos + 5:pos + 5 + name_len]
                return name.decode("ascii", "replace") if len(name) == name_len else None
            pos += ext_len
    except IndexError:
        pass
    return None


def _record_dns(udp, dns_queries: Counter, ip_names: dict) -> None:
    try:
        msg = dpkt.dns.DNS(udp.data)
    except (dpkt.UnpackError, IndexError):
        return
    if not msg.qd:
        return
    qname = msg.qd[0].name.lower()
    if msg.qr == dpkt.dns.DNS_Q:
        dns_queries[qname] += 1
        return
    # Map every answered address back to the name the client asked for,
    # so encrypted flows to that address can still be labeled.
    for rr in msg.an:
        # A malformed or crafted answer can hold an address of the wrong length.
        if rr.type == dpkt.dns.DNS_A and len(rr.rdata) == 4:
            ip_names.setdefault(_ip_str(rr.ip), qname)
        elif rr.type == dpkt.dns.DNS_AAAA and len(rr.rdata) == 16:
            ip_names.setdefault(_ip_str(rr.ip6), qname)


def _new_flow(proto: str, src: str, sport: int, dst: str, dport: int, ts: float) -> dict:
    # Captures often start mid-conversation; if the first packet we see comes
    # from a well-known server port, flip it so src is the client.
    if (proto, sport) in config.PORT_SERVICE_MAP and (proto, dport) not in config.PORT_SERVICE_MAP:
        src, sport, dst, dport = dst, dport, src, sport
    return {
        "src": src, "sport": sport, "dst": dst, "dport": dport, "proto": proto,
        "start": ts, "end": ts, "packets_fwd": 0, "bytes_fwd": 0,
        "packets_rev": 0, "bytes_rev": 0, "sni": None, "tls_buf": None,
    }


def parse_pcap(path: Path) -> ParseResult:
    open_flows: dict[tuple, dict] = {}
    closed_flows: list[dict] = []
    protocols: Counter = Counter()
    dns_queries: Counter = Counter()
    ip_names: dict[str, str] = {}
    total_packets = total_bytes = 0
    first_ts = last_ts = None
    idle_timeout = config.FLOW_IDLE_TIMEOUT_SECONDS

    with open(path, "rb") as f:
        reader = dpkt.pcap.UniversalReader(f)
        datalink = reader.datalink()
        for ts, buf in reader:
            ts = float(ts)
            total_packets += 1
            total_bytes += len(buf)
            if first_ts is None:
                first_ts = ts
            last_ts = ts

            try:
                l3 = _decode_link(buf, datalink)
            except (dpkt.UnpackError, IndexError):
                protocols["Malformed"] += 1
                continue
            if not isinstance(l3, (dpkt.ip.IP, dpkt.ip6.IP6)):
                is_known = isinstance(l3, dpkt.Packet)
                protocols[type(l3).__name__.upper() if is_known else "Other-L2"] += 1
                continue

            # For IPv6, dpkt's .p is the protocol after any extension headers.
            proto = PROTO_NAMES.get(l3.p, f"IP-{l3.p}")
            protocols[proto] += 1
            src, dst = _ip_str(l3.src), _ip_str(l3.dst)
            l4 = l3.data
            sport = dport = 0
            if isinstance(l4, (dpkt.tcp.TCP, dpkt.udp.UDP)):
                sport, dport = l4.sport, l4.dport
                if isinstance(l4, dpkt.udp.UDP) and 53 in (sport, dport):
                    _record_dns(l4, dns_queries, ip_names)

            # Both directions of a conversation share one key.
            a, b = (src, sport), (dst, dport)
            key = (proto, a, b) if a <= b else (proto, b, a)
            flow = open_flows.get(key)
            if flow is not None and ts - flow["end"] > idle_timeout:
                closed_flows.append(open_flows.pop(key))
                flow = None
            if flow is None:
                flow = open_flows[key] = _new_flow(proto, src, sport, dst, dport, ts)

            flow["end"] = ts
            forward = (src, sport) == (flow["src"], flow["sport"])
            if forward:
                flow["packets_fwd"] += 1
                flow["bytes_fwd"] += len(buf)
            else:
                flow["packets_rev"] += 1
                flow["bytes_rev"] += len(buf)

            # Client-to-server TLS: buffer the handshake until the SNI shows up.
            if forward and isinstance(l4, dpkt.tcp.TCP) and flow["sni"] is None and l4.data:
                tls_buf = flow["tls_buf"]
                if tls_buf is None and l4.data[0] == 0x16:
                    tls_buf = b""
                if tls_buf is not None:
                    tls_buf += bytes(l4.data)
                    flow["sni"] = _sni_from_client_hello(tls_buf)
                    done = flow["sni"] is not None or len(tls_buf) > config.TLS_SNI_BUFFER_LIMIT
                    flow["tls_buf"] = None if done else tls_buf

    closed_flows.extend(open_flows.values())
    return ParseResult(
        pcap=str(path),
        flows=_flows_to_frame(closed_flows, ip_names),
        first_ts=first_ts,
        last_ts=last_ts,
        total_packets=total_packets,
        total_bytes=total_bytes,
        protocols=protocols,
        dns_queries=dns_queries,
    )


def _flows_to_frame(flows: list[dict], ip_names: dict[str, str]) -> pd.DataFrame:
    if not flows:
        return pd.DataFrame(columns=FLOW_COLUMNS)
    df = pd.DataFrame(flows).drop(columns=["tls_buf"])
    df["duration"] = df["end"] - df["start"]
    df["packets"] = df["packets_fwd"] + df["packets_rev"]
    df["bytes"] = df["bytes_fwd"] + df["bytes_rev"]
    df["service"] = [
        config.PORT_SERVICE_MAP.get((p, port), f"{p}/{port}" if port else p)
        for p, port in zip(df["proto"], df["dport"])
    ]
    # Best name for the server: TLS SNI, else the DNS name that resolved to it.
    df["host"] = df["sni"].where(df["sni"].notna(), df["dst"].map(ip_names))
    return df[FLOW_COLUMNS].sort_values("bytes", ascending=False, ignore_index=True)


def newest_capture() -> Path:
    captures = sorted(config.CAPTURES_DIR.glob(config.CAPTURE_GLOB), key=lambda p: p.stat().st_mtime)
    if not captures:
        sys.exit(f"No captures found in {config.CAPTURES_DIR}")
    return captures[-1]


if __name__ == "__main__":
    pcap = Path(sys.argv[1]) if len(sys.argv) > 1 else newest_capture()
    started = time.perf_counter()
    result = parse_pcap(pcap)
    elapsed = time.perf_counter() - started

    config.OUTPUT_DIR.mkdir(exist_ok=True)
    out_csv = config.OUTPUT_DIR / f"flows_{pcap.stem}.csv"
    result.flows.to_csv(out_csv, index=False)
    print(f"{pcap.name}: {result.total_packets} packets, {result.total_bytes} bytes, "
          f"{len(result.flows)} flows in {elapsed:.1f}s -> {out_csv}")
