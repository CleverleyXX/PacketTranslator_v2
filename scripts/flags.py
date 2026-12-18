"""Stage 3: apply a fixed rule list to parsed flows and report potentially malicious activity.

Code decides what gets flagged, so the LLM only explains findings and never detects them.
A flag means "worth a look", not "this is an attack". Each flag carries the counts behind
it and a Wireshark display filter for checking it against the raw capture.
"""
import ipaddress
from collections import Counter
from datetime import datetime

import pandas as pd

import config

LOCAL_NETWORKS = [ipaddress.ip_network(net) for net in config.LOCAL_NETWORKS]
SEVERITY_ORDER = {"medium": 0, "low": 1}
# Routine neighbor and group-membership chatter, which says nothing about scanning.
SWEEP_IGNORED_PROTOCOLS = ["ICMPv6", "IGMP"]


def is_local(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in LOCAL_NETWORKS)


def _is_internet(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return not (is_local(ip) or addr.is_multicast or addr.is_loopback
                or addr.is_unspecified or ip == "255.255.255.255")


def address_scope(ip: str) -> str:
    """Label an address for the digest: local, internet, multicast or broadcast."""
    addr = ipaddress.ip_address(ip)
    if addr.is_multicast:
        return "multicast"
    # A capture does not record subnet masks, so a private address ending in .255 is
    # taken to be a subnet broadcast. That holds for the /24 networks home routers use.
    if ip == "255.255.255.255" or (addr.version == 4 and is_local(ip) and ip.endswith(".255")):
        return "broadcast"
    return "local" if is_local(ip) or addr.is_loopback or addr.is_unspecified else "internet"


def _is_local_unicast(ip: str) -> bool:
    return is_local(ip) and not ipaddress.ip_address(ip).is_multicast


def _ip_filter(ip: str) -> str:
    return f"{'ipv6' if ':' in ip else 'ip'}.addr == {ip}"


def _pair_filter(src: str, dst: str) -> str:
    return f"{_ip_filter(src)} && {_ip_filter(dst)}"


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts).isoformat(timespec="seconds")


def _flag(rule: str, severity: str, reason: str, wireshark_filter: str,
          rows: pd.DataFrame, **evidence) -> dict:
    # A request nobody answered reads very differently from a working conversation,
    # so it goes in the sentence the LLM is most likely to repeat.
    unanswered = int((rows["packets_rev"] == 0).sum())
    if unanswered == len(rows):
        reason += " No reply was seen."
    elif unanswered:
        reason += f" {unanswered} of {len(rows)} conversations got no reply."
    return {
        "rule": rule,
        "severity": severity,
        "reason": reason,
        "wireshark_filter": wireshark_filter,
        "evidence": {
            **evidence,
            "flows": int(len(rows)),
            "unanswered_flows": unanswered,
            "packets": int(rows["packets"].sum()),
            "bytes": int(rows["bytes"].sum()),
            "first_seen": _iso(float(rows["start"].min())),
        },
    }


def _listed(values) -> list:
    return [v.item() if hasattr(v, "item") else v
            for v in sorted(values)[:config.FLAG_MAX_LISTED_VALUES]]


def _peak_window(group: pd.DataFrame, column: str) -> pd.DataFrame:
    """Return the flows from the time window holding the most distinct values of column."""
    rows = group.sort_values("start")
    times, values = rows["start"].tolist(), rows[column].tolist()
    seen: Counter = Counter()
    left = best_left = best_right = best_count = 0
    for right, (ts, value) in enumerate(zip(times, values)):
        seen[value] += 1
        while ts - times[left] > config.FLAG_WINDOW_SECONDS:
            seen[values[left]] -= 1
            if not seen[values[left]]:
                del seen[values[left]]
            left += 1
        if len(seen) > best_count:
            best_count, best_left, best_right = len(seen), left, right
    return rows.iloc[best_left:best_right + 1]


def _plaintext_protocols(flows: pd.DataFrame) -> list[dict]:
    matches = flows[flows["service"].isin(config.PLAINTEXT_SERVICES)]
    flags = []
    for (src, dst, proto, port, service), rows in matches.groupby(
            ["src", "dst", "proto", "dport", "service"]):
        host = rows["host"].dropna().iloc[0] if rows["host"].notna().any() else None
        flags.append(_flag(
            "plaintext_protocol", config.PLAINTEXT_SERVICES[service],
            f"{src} used {service}, which is not encrypted, to reach {host or dst}.",
            f"{_pair_filter(src, dst)} && {proto.lower()}.port == {port}", rows,
            src=src, dst=dst, host=host, proto=proto, port=int(port), service=service))
    return flags


def _unusual_ports(flows: pd.DataFrame) -> list[dict]:
    known = [(p, port) in config.PORT_SERVICE_MAP for p, port in zip(flows["proto"], flows["dport"])]
    matches = flows[~pd.Series(known, index=flows.index) & (flows["dport"] > 0)
                    & flows["dst"].map(_is_internet)]
    flags = []
    for (src, dst, proto), rows in matches.groupby(["src", "dst", "proto"]):
        ports = rows["dport"].unique()
        port_text = ", ".join(str(p) for p in _listed(ports))
        flags.append(_flag(
            "unusual_port", "low",
            f"{src} contacted internet host {dst} on uncommon {proto} port(s) {port_text}.",
            f"{_pair_filter(src, dst)} && {proto.lower()}", rows,
            src=src, dst=dst, proto=proto, port_count=int(len(ports)), ports=_listed(ports)))
    return flags


def _unexpected_dns(flows: pd.DataFrame) -> list[dict]:
    allowed = config.ALLOWED_DNS_RESOLVERS
    matches = flows[flows["dport"].isin(config.DNS_PORTS) & ~flows["dst"].isin(allowed)
                    & ~flows["src"].isin(allowed)
                    & ~flows["dst"].map(lambda ip: ipaddress.ip_address(ip).is_multicast)]
    flags = []
    for (src, dst, proto, port), rows in matches.groupby(["src", "dst", "proto", "dport"]):
        flags.append(_flag(
            "unexpected_dns_resolver", "medium",
            f"{src} sent DNS lookups to {dst}, which is not a configured resolver.",
            f"{_pair_filter(src, dst)} && {proto.lower()}.port == {port}", rows,
            src=src, dst=dst, proto=proto, port=int(port)))
    return flags


def _port_scans(flows: pd.DataFrame) -> list[dict]:
    flags = []
    for (src, dst), group in flows[flows["dport"] > 0].groupby(["src", "dst"]):
        rows = _peak_window(group, "dport")
        ports = rows["dport"].unique()
        if len(ports) < config.FLAG_PORT_SCAN_MIN_PORTS:
            continue
        flags.append(_flag(
            "port_scan", "medium",
            f"{src} tried {len(ports)} different ports on {dst} within "
            f"{config.FLAG_WINDOW_SECONDS} seconds.",
            _pair_filter(src, dst), rows,
            src=src, dst=dst, port_count=int(len(ports)), ports=_listed(ports)))
    return flags


def _fan_out(candidates: pd.DataFrame, rule: str, severity: str, minimum: int, place: str) -> list[dict]:
    flags = []
    for src, group in candidates.groupby("src"):
        rows = _peak_window(group, "dst")
        hosts = rows["dst"].unique()
        if len(hosts) < minimum:
            continue
        flags.append(_flag(
            rule, severity,
            f"{src} contacted {len(hosts)} different {place} hosts within "
            f"{config.FLAG_WINDOW_SECONDS} seconds.",
            _ip_filter(src), rows,
            src=src, host_count=int(len(hosts)), hosts=_listed(hosts)))
    return flags


def _local_sweeps(flows: pd.DataFrame) -> list[dict]:
    candidates = flows[flows["dst"].map(_is_local_unicast)
                       & ~flows["proto"].isin(SWEEP_IGNORED_PROTOCOLS)]
    return _fan_out(candidates, "local_sweep", "medium", config.FLAG_LOCAL_SWEEP_MIN_HOSTS, "local")


def _internet_fan_out(flows: pd.DataFrame) -> list[dict]:
    candidates = flows[flows["dst"].map(_is_internet)]
    return _fan_out(candidates, "internet_fan_out", "low", config.FLAG_INTERNET_FANOUT_MIN_HOSTS, "internet")


RULES = [_plaintext_protocols, _unusual_ports, _unexpected_dns,
         _port_scans, _local_sweeps, _internet_fan_out]


def detect_flags(flows: pd.DataFrame) -> tuple[list[dict], dict[str, int]]:
    """Run every rule. Returns the flags, plus how many per rule were dropped by the caps.

    Each rule keeps at most FLAG_MAX_PER_RULE, and FLAG_MAX_TOTAL across all rules,
    most severe first, then largest by bytes.
    """
    if flows.empty:
        return [], {}
    flags: list[dict] = []
    omitted: dict[str, int] = {}
    for rule in RULES:
        found = sorted(rule(flows), key=lambda f: f["evidence"]["bytes"], reverse=True)
        kept = found[:config.FLAG_MAX_PER_RULE]
        flags.extend(kept)
        if len(found) > len(kept):
            omitted[found[0]["rule"]] = len(found) - len(kept)
    flags.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], -f["evidence"]["bytes"]))
    for dropped in flags[config.FLAG_MAX_TOTAL:]:
        omitted[dropped["rule"]] = omitted.get(dropped["rule"], 0) + 1
    return flags[:config.FLAG_MAX_TOTAL], omitted
