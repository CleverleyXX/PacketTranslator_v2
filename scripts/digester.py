"""Stage 2: reduce parsed flows to a TrafficDigest, the JSON contract handed to the LLM.

Usage: python3 scripts/digester.py [capture.pcap]   (default: newest file in captures/)
"""
import json
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

import pandas as pd

import config
from flags import address_scope, detect_flags
from parse_pcap import ParseResult, newest_capture, parse_pcap


@dataclass
class TrafficDigest:
    source_pcap: str
    window_start: str
    window_end: str
    duration_seconds: float
    total_packets: int
    total_bytes: int
    total_flows: int
    protocols: dict[str, int]          # packets per protocol
    services: dict[str, int]           # bytes per service (HTTPS, DNS, QUIC, ...)
    flow_duration: dict[str, float]    # seconds: min / median / p95 / max
    top_talkers: list[dict]            # hosts by bytes sent + received
    top_domains: list[dict]            # server names by bytes
    top_ports: list[dict]              # server ports by flow count
    top_flows: list[dict]              # largest individual conversations
    dns_queries: list[dict]            # most-queried names
    flags: list[dict] = field(default_factory=list)  # filled by the filter stage
    flags_omitted: dict[str, int] = field(default_factory=dict)  # per rule, dropped by the cap

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(asdict(self), indent=indent)


def _iso(ts: float | None) -> str:
    return datetime.fromtimestamp(ts).isoformat(timespec="seconds") if ts is not None else ""


def _base_domain(host: str) -> str:
    # Rough grouping: rr3---sn-abc.googlevideo.com -> googlevideo.com.
    # Wrong for two-part suffixes like .co.uk, which is fine for a summary.
    return ".".join(host.split(".")[-2:])


def _records(df: pd.DataFrame) -> list[dict]:
    # Round-trip through JSON to turn numpy scalars into plain Python types.
    return json.loads(df.to_json(orient="records"))


def _top_talkers(flows: pd.DataFrame) -> list[dict]:
    as_src = flows[["src", "bytes_fwd", "bytes_rev"]].set_axis(["ip", "sent", "received"], axis=1)
    as_dst = flows[["dst", "bytes_rev", "bytes_fwd"]].set_axis(["ip", "sent", "received"], axis=1)
    hosts = pd.concat([as_src, as_dst]).groupby("ip").agg(
        sent=("sent", "sum"), received=("received", "sum"), flows=("sent", "size"))
    hosts["bytes"] = hosts["sent"] + hosts["received"]
    hosts = hosts.nlargest(config.TOP_N_TALKERS, "bytes").reset_index()
    # "scope" keeps multicast and broadcast addresses from reading as internet hosts.
    hosts["scope"] = hosts["ip"].map(address_scope)
    return _records(hosts[["ip", "scope", "bytes", "sent", "received", "flows"]])


def _top_domains(flows: pd.DataFrame) -> list[dict]:
    named = flows.dropna(subset=["host"])
    domains = (named.assign(domain=named["host"].map(_base_domain))
               .groupby("domain").agg(bytes=("bytes", "sum"), flows=("bytes", "size"))
               .nlargest(config.TOP_N_DOMAINS, "bytes").reset_index())
    return _records(domains)


def _top_ports(flows: pd.DataFrame) -> list[dict]:
    ports = (flows[flows["dport"] > 0]
             .groupby(["proto", "dport", "service"])
             .agg(flows=("bytes", "size"), bytes=("bytes", "sum"))
             .nlargest(config.TOP_N_PORTS, "flows").reset_index()
             .rename(columns={"dport": "port"}))
    return _records(ports)


def _services(flows: pd.DataFrame) -> dict[str, int]:
    """Bytes per service: the top TOP_N_SERVICES by name, the rest summed as one entry.

    A port scan otherwise adds one entry per probed port, and those ports are already
    in the scan's flag.
    """
    totals = flows.groupby("service")["bytes"].sum().sort_values(ascending=False)
    services = {k: int(v) for k, v in totals.head(config.TOP_N_SERVICES).items()}
    rest = totals.iloc[config.TOP_N_SERVICES:]
    if len(rest):
        services[f"Other ({len(rest)} services)"] = int(rest.sum())
    return services


def _top_flows(flows: pd.DataFrame) -> list[dict]:
    top = flows.nlargest(config.TOP_N_FLOWS, "bytes").copy()
    top["duration"] = top["duration"].round(1)
    return _records(top[["src", "dst", "dport", "proto", "service", "host",
                         "duration", "packets", "bytes"]])


def build_digest(result: ParseResult, flagged: tuple[list[dict], dict[str, int]] | None = None) -> TrafficDigest:
    """Summarize a parsed capture. Pass detect_flags() output as flagged to reuse it."""
    flows = result.flows
    duration = (result.last_ts - result.first_ts) if result.first_ts is not None else 0.0
    if flows.empty:
        flow_duration = {}
    else:
        d = flows["duration"]
        flow_duration = {"min": d.min(), "median": d.median(), "p95": d.quantile(0.95), "max": d.max()}
        flow_duration = {k: round(float(v), 2) for k, v in flow_duration.items()}
    flags, flags_omitted = flagged if flagged is not None else detect_flags(flows)

    return TrafficDigest(
        source_pcap=Path(result.pcap).name,
        window_start=_iso(result.first_ts),
        window_end=_iso(result.last_ts),
        duration_seconds=round(duration, 1),
        total_packets=result.total_packets,
        total_bytes=result.total_bytes,
        total_flows=len(flows),
        protocols=dict(result.protocols.most_common()),
        services=_services(flows),
        flow_duration=flow_duration,
        top_talkers=_top_talkers(flows) if not flows.empty else [],
        top_domains=_top_domains(flows) if not flows.empty else [],
        top_ports=_top_ports(flows) if not flows.empty else [],
        top_flows=_top_flows(flows) if not flows.empty else [],
        dns_queries=[{"name": name, "count": count}
                     for name, count in result.dns_queries.most_common(config.TOP_N_DNS_QUERIES)],
        flags=flags,
        flags_omitted=flags_omitted,
    )


if __name__ == "__main__":
    pcap = Path(sys.argv[1]) if len(sys.argv) > 1 else newest_capture()

    started = time.perf_counter()
    result = parse_pcap(pcap)
    parsed = time.perf_counter()
    digest = build_digest(result)
    digested = time.perf_counter()

    config.OUTPUT_DIR.mkdir(exist_ok=True)
    out_json = config.OUTPUT_DIR / f"digest_{pcap.stem}.json"
    out_json.write_text(digest.to_json())
    print(f"{pcap.name}: parse {parsed - started:.1f}s, digest {digested - parsed:.2f}s, "
          f"{digest.total_flows} flows -> {out_json}")
