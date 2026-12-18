"""Replace addresses and names in digests and explanations before outside people see them.

What is replaced, consistently across every file (the same device keeps the same label):
- Local IPv4 addresses (config.LOCAL_NETWORKS): each /24 network becomes 10.200.N.0/24,
  keeping the last number, so the router (.1) and broadcast (.255) stay recognisable. Local stays local.
- Internet IPv4 addresses: numbered in order from 198.18.0.1 (a range reserved for testing).
- IPv6 addresses: link-local -> fe80::N, unique-local -> fd00::N, global -> 2001:db8::N.
- MAC addresses: 02:00:00:00:00:NN.
- Domain names from the digest (server names, DNS lookups and the domains they group
  into): the registered domain becomes domainN.example, and anything in front of it becomes
  hN, because subdomains can carry locations or account names. Reverse-DNS names
  (x.in-addr.arpa) are rewritten from the anonymized address.
Kept as they are: names and addresses reserved for examples and testing (*.example,
*.test, *.invalid, 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), which identify nothing;
multicast, broadcast, loopback and unspecified addresses, ports, counts,
byte figures and times. Times show when the capture ran; cut them by hand if that matters.

Wireshark filters stay valid, because an address is replaced the same way inside a filter
as everywhere else. Each flag's filter still selects the right packets in a capture that
has been anonymized the same way, but not in the original capture.

The mapping is saved to output/anon/mapping.json and reused on later runs. It is the key
to undo the anonymization, so it never leaves this machine (output/ is gitignored).

Any domain-like text left in an explanation that the digest did not contain is listed as
a warning. Check those by hand: a model may have invented or reworded a name.

Usage: python3 scripts/anonymize.py [digest.json ...]
       (default: every digest in output/ and every explanation written from it)
       Results go to output/anon/ under the same file names.
"""
import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

import config
from flags import is_local

ANON_DIR = config.OUTPUT_DIR / "anon"
MAPPING_FILE = ANON_DIR / "mapping.json"

IPV4 = r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)"
# A colon after the address ("SNMP to fe80::1: low") is punctuation, not part of it.
IPV6 = r"(?<![\w:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{1,4}|(?<=::))(?!\w|:[\w:])"
MAC = r"(?<![\w:])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![\w:])"
DOMAIN_LIKE = re.compile(r"(?<![\w.-])(?:[A-Za-z0-9_-]+\.)+[A-Za-z][A-Za-z0-9-]+(?![\w-])")
# Dotted words that are not domains: Wireshark fields, file names, the replacement names.
NOT_DOMAINS = re.compile(r"^(?:ip|ipv6|tcp|udp|eth|frame|dns|tls|http|icmp|icmpv6|arp|quic)\.\w+"
                         r"|\.(?:json|md|csv|py|pcap|pcapng|txt)$|\.example$|\.in-addr\.arpa$|^e\.g$|^i\.e$", re.I)
KEEP_SCOPES = ("is_multicast", "is_loopback", "is_unspecified")
RESERVED_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
RESERVED_SUFFIXES = (".example", ".test", ".invalid")


class Anonymizer:
    def __init__(self, mapping: dict | None = None):
        m = mapping or {}
        self.ips: dict[str, str] = m.get("ips", {})
        self.subnets: dict[str, int] = m.get("subnets", {})
        self.domains: dict[str, str] = m.get("domains", {})
        self.hosts: dict[str, str] = m.get("hosts", {})
        self.macs: dict[str, str] = m.get("macs", {})
        self.counters: dict[str, int] = m.get("counters", {})

    def mapping(self) -> dict:
        return {"ips": self.ips, "subnets": self.subnets, "domains": self.domains,
                "hosts": self.hosts, "macs": self.macs, "counters": self.counters}

    def _next(self, name: str) -> int:
        self.counters[name] = self.counters.get(name, 0) + 1
        return self.counters[name]

    # --- addresses ---
    def ip(self, text: str) -> str:
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return text  # looked like an address but is not one, e.g. 999.1.1.1
        if (any(getattr(addr, attr) for attr in KEEP_SCOPES) or text == "255.255.255.255"
                or any(addr in net for net in RESERVED_NETS)):
            return text
        key = addr.compressed
        # A home IPv6 address saved as an internet one, before its range was added to
        # LOCAL_NETWORKS, gets a new label that reads as local.
        stale = self.ips.get(key, "").startswith("2001:db8::") and is_local(key)
        if key not in self.ips or stale:
            self.ips[key] = self._new_ip(addr)
        return self.ips[key]

    def _new_ip(self, addr) -> str:
        if addr.version == 4:
            # The project's own idea of local, so a flag about an "internet host" still is one.
            if is_local(str(addr)):
                subnet = str(ipaddress.ip_network(f"{addr}/24", strict=False))
                if subnet not in self.subnets:
                    self.subnets[subnet] = self._next("subnet")
                return f"10.200.{self.subnets[subnet]}.{addr.packed[3]}"
            n = self._next("internet4") - 1
            n = n // 254 * 256 + n % 254 + 1  # skip .0 and .255 in each block of 256
            return f"198.{18 + (n >> 16)}.{(n >> 8) & 255}.{n & 255}"
        if addr.is_link_local:
            return f"fe80::{self._next('linklocal6'):x}"
        if is_local(str(addr)):
            return f"fd00::{self._next('ula6'):x}"
        return f"2001:db8::{self._next('global6'):x}"

    def mac(self, text: str) -> str:
        key = text.lower()
        if key == "ff:ff:ff:ff:ff:ff":
            return text
        if key not in self.macs:
            n = self._next("mac")
            self.macs[key] = f"02:00:00:00:{n >> 8 & 255:02x}:{n & 255:02x}"
        return self.macs[key]

    # --- names ---
    def name(self, host: str) -> str:
        key = host.lower().rstrip(".")
        if key in self.hosts:
            return self.hosts[key]
        if key.endswith(".in-addr.arpa"):
            octets = key.removesuffix(".in-addr.arpa").split(".")
            if len(octets) == 4:
                new = ".".join(reversed(self.ip(".".join(reversed(octets))).split(".")))
                self.hosts[key] = f"{new}.in-addr.arpa"
                return self.hosts[key]
        if key.endswith(RESERVED_SUFFIXES):
            return host
        labels = key.split(".")
        if all(label.startswith("_") or label in ("tcp", "udp", "local") for label in labels):
            return host  # a service type such as _googlecast._tcp.local names no device
        base = ".".join(labels[-2:])
        if base not in self.domains:
            self.domains[base] = f"domain{self._next('domain')}.example"
        self.hosts[base] = self.domains[base]
        if key != base:
            self.hosts[key] = f"h{self._next('host')}.{self.domains[base]}"
        return self.hosts[key]

    def learn_names(self, digest: dict) -> None:
        """Register every name the digest holds, so free text mentioning them is caught."""
        names = [d["domain"] for d in digest.get("top_domains", [])]
        names += [f["host"] for f in digest.get("top_flows", []) if f.get("host")]
        names += [q["name"] for q in digest.get("dns_queries", [])]
        names += [f["evidence"]["host"] for f in digest.get("flags", []) if f["evidence"].get("host")]
        for host in names:
            self.name(host)

    # --- text ---
    def text(self, text: str) -> str:
        known = sorted(self.hosts, key=len, reverse=True)
        parts = [MAC, IPV6, IPV4]
        if known:
            # Names first: a reverse-DNS name starts like an address and must win.
            parts.insert(0, r"(?<![\w.-])(?:" + "|".join(map(re.escape, known)) + r")(?![\w-]|\.\w)")
        pattern = re.compile("|".join(f"({p})" for p in parts), re.I)

        def replace(match: re.Match) -> str:
            value = match.group()
            if known and match.group(1):
                return self.name(value)
            if re.fullmatch(MAC, value):
                return self.mac(value)
            return self.ip(value)

        return pattern.sub(replace, text)

    def value(self, node):
        if isinstance(node, dict):
            return {self.value(k) if isinstance(k, str) else k: self.value(v) for k, v in node.items()}
        if isinstance(node, list):
            return [self.value(v) for v in node]
        if isinstance(node, str):
            return self.text(node)
        return node


def leftover_names(text: str) -> list[str]:
    found = {m.group() for m in DOMAIN_LIKE.finditer(text)}
    return sorted(n for n in found if not NOT_DOMAINS.search(n) and not re.fullmatch(r"[\d.]+", n))


def load() -> Anonymizer:
    return Anonymizer(json.loads(MAPPING_FILE.read_text()) if MAPPING_FILE.exists() else None)


def save(anon: Anonymizer) -> None:
    ANON_DIR.mkdir(parents=True, exist_ok=True)
    MAPPING_FILE.write_text(json.dumps(anon.mapping(), indent=2))


def explanations_for(digest_path: Path) -> list[Path]:
    stem = digest_path.stem.removeprefix("digest_")
    return sorted(config.OUTPUT_DIR.glob(f"explain_{stem}_*.json"))


def anonymize_digest(anon: Anonymizer, digest_path: Path, out_dir: Path = ANON_DIR) -> list[str]:
    """Write the anonymized digest and its explanations to out_dir. Returns warnings."""
    out_dir.mkdir(parents=True, exist_ok=True)
    digest = json.loads(digest_path.read_text())
    anon.learn_names(digest)
    (out_dir / digest_path.name).write_text(json.dumps(anon.value(digest), indent=2))
    warnings = []
    for path in explanations_for(digest_path):
        saved = json.loads(path.read_text())
        saved["explanation"] = anon.text(saved["explanation"])
        (out_dir / path.name).write_text(json.dumps(saved, indent=2))
        (out_dir / path.with_suffix(".md").name).write_text(saved["explanation"] + "\n")
        warnings += [f"{path.name}: unrecognised name '{n}'" for n in leftover_names(saved["explanation"])]
    return warnings


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("digests", nargs="*", type=Path)
    args = parser.parse_args()
    digests = args.digests or sorted(config.OUTPUT_DIR.glob("digest_*.json"))

    anon = load()
    warnings = []
    for digest_path in digests:
        warnings += anonymize_digest(anon, digest_path)
        print(f"{digest_path.name}: digest and {len(explanations_for(digest_path))} explanations -> {ANON_DIR}")
    save(anon)
    print(f"{len(anon.ips)} addresses, {len(anon.domains)} domains, {len(anon.hosts)} names mapped. "
          f"Key: {MAPPING_FILE} (keep private)")
    for w in warnings:
        print("  CHECK", w)
    sys.exit(0)
