"""The project's saved Wireshark and tcpdump filters, generated from config.py.

One list below defines every filter: a Wireshark display filter and, where BPF can say the
same thing, a tcpdump/dumpcap capture filter. Ports and address ranges come from config.py,
so the filters always match what the flag rules look for.

Writes:
  filters/wireshark/dfilters        display filters  (Wireshark's saved-filter file)
  filters/wireshark/dfilter_buttons the same filters as toolbar buttons
  filters/wireshark/cfilters        capture filters
  filters/tcpdump/<name>.bpf        one file per capture filter, for tcpdump -F
  filters/FILTERS.md                the table of every filter, for the report
Filters that need this network's addresses (config_local.py) go to filters/local/
instead, which is gitignored.

--check runs every filter against captures: tshark must accept each display filter, tcpdump
must compile each capture filter, and when a filter has both forms they must select the
same number of packets. --install copies the Wireshark files into a "PacketTranslator"
profile (pick it under Edit > Configuration Profiles).

Usage: python3 scripts/filters.py [--check [capture.pcap ...]] [--install]
"""
import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import config

FILTERS_DIR = config.PROJECT_ROOT / "filters"
LOCAL_DIR = FILTERS_DIR / "local"
IP6_TCP = "ip6 and ip6[6] == 6"
# BPF's "icmp6" misses ICMPv6 behind a hop-by-hop header, which multicast listener reports use.
ICMP6 = "(icmp6 or (ip6 and ip6[6] == 0 and ip6[40] == 58))"
PROFILE_DIR = Path.home() / ".config" / "wireshark" / "profiles" / "PacketTranslator"


def _ports(proto: str, services: list[str] | None = None) -> list[int]:
    return sorted({port for (p, port), name in config.PORT_SERVICE_MAP.items()
                   if p == proto and (services is None or name in services)})


def _v4_nets() -> list[str]:
    return [n for n in config.SHARED_LOCAL_NETWORKS if ":" not in n]


def _v6_nets() -> list[str]:
    return [n for n in config.SHARED_LOCAL_NETWORKS if ":" in n]


def _ws_set(ports: list[int]) -> str:
    return "{" + ", ".join(map(str, ports)) + "}"


def _bpf_ports(proto: str, ports: list[int], direction: str = "") -> str:
    d = f"{direction} " if direction else ""
    return "(" + " or ".join(f"{proto} {d}port {p}" for p in ports) + ")"


def _ws_local(field: str) -> str:
    """Wireshark test that an address field is local, IPv4 or IPv6."""
    v4 = " || ".join(f"ip.{field} == {n}" for n in _v4_nets())
    v6 = " || ".join(f"ipv6.{field} == {n}" for n in _v6_nets())
    return f"({v4} || {v6})"


def _bpf_local(direction: str) -> str:
    return "(" + " or ".join(f"{direction} net {n}" for n in config.SHARED_LOCAL_NETWORKS) + ")"


def build() -> list[dict]:
    """Every filter: name, what it shows, display filter, capture filter (or None), site-specific."""
    plain = list(config.PLAINTEXT_SERVICES)
    plain_tcp, plain_udp = _ports("TCP", plain), _ports("UDP", plain)
    dns_ports = config.DNS_PORTS
    known_tcp, known_udp = _ports("TCP"), _ports("UDP")
    chatter_udp = _ports("UDP", ["mDNS", "SSDP", "LLMNR", "NetBIOS", "DHCP"])
    admin = _ports("TCP", ["SSH", "Telnet", "SMB", "RDP"]) + [5900]

    f = [
        # --- Matching the flag rules ---
        dict(name="Plaintext services",
             about="Unencrypted services the plaintext_protocol rule flags, by port "
                   f"({', '.join(plain)}).",
             display=f"tcp.port in {_ws_set(plain_tcp)} || udp.port in {_ws_set(plain_udp)}",
             bpf=f"{_bpf_ports('tcp', plain_tcp)} or {_bpf_ports('udp', plain_udp)}"),
        dict(name="Plaintext protocols, any port",
             about="Same services found by Wireshark's dissectors, so also on unusual ports.",
             display="ftp || ftp-data || telnet || tftp || snmp || http", bpf=None),
        dict(name="Credentials in the clear",
             about="Logins that anyone on the path could read: HTTP auth headers, FTP USER/PASS, Telnet.",
             display='http.authorization || ftp.request.command in {"USER", "PASS"} || telnet',
             bpf=None),
        dict(name="DNS to outside servers",
             about="DNS (plain or DNS-over-TLS) sent to a server that is not on the local network. "
                   "Lookups that skip the home's resolver; the unexpected_dns_resolver rule.",
             display=f"(udp.dstport in {_ws_set(dns_ports)} || tcp.dstport in {_ws_set(dns_ports)}) "
                     f"&& !{_ws_local('dst')} && !(ip.dst == 224.0.0.0/4 || ipv6.dst == ff00::/8)",
             bpf=f"({_bpf_ports('udp', dns_ports, 'dst')} or {_bpf_ports('tcp', dns_ports, 'dst')}) "
                 f"and not {_bpf_local('dst')} and not dst net 224.0.0.0/4 and not dst net ff00::/8"),
        dict(name="DNS errors",
             about="DNS replies that report a failure (NXDOMAIN, SERVFAIL...). A burst can mean "
                   "a misconfigured device or software trying made-up names.",
             display="dns.flags.response == 1 && dns.flags.rcode != 0",
             # UDP header is 8 bytes; the DNS flags' low 4 bits (byte 3) are the rcode, the top bit QR.
             bpf="udp src port 53 and udp[10] & 0x80 != 0 and udp[11] & 0x0f != 0"),
        dict(name="Connection attempts (SYN)",
             about="TCP connection openings. Many to one host is a port scan, to many hosts a sweep: "
                   "the port_scan and local_sweep rules.",
             display="tcp.flags.syn == 1 && tcp.flags.ack == 0",
             # BPF's tcp[] only reads IPv4, so IPv6 is checked by offset (40-byte header,
             # flags at byte 13 of TCP). Packets with IPv6 extension headers are missed.
             bpf=f"(tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn) or ({IP6_TCP} and ip6[53] & 0x12 == 0x02)"),
        dict(name="Refused connections",
             about="TCP resets and ICMP 'port unreachable': what a scan of closed ports gets back.",
             display="tcp.flags.reset == 1 || (icmp.type == 3 && icmp.code == 3) "
                     "|| (icmpv6.type == 1 && icmpv6.code == 4)",
             bpf="(tcp[tcpflags] & tcp-rst != 0) or (icmp[icmptype] == icmp-unreach and icmp[icmpcode] == 3) "
                 f"or ({IP6_TCP} and ip6[53] & 0x04 != 0) or (ip6 and ip6[6] == 58 and ip6[40] == 1 and ip6[41] == 4)"),
        dict(name="Unanswered connection attempts",
             about="SYNs sent again because nothing answered.",
             display="tcp.flags.syn == 1 && tcp.flags.ack == 0 && tcp.analysis.retransmission", bpf=None),
        dict(name="Uncommon ports to the internet",
             about="Traffic to internet hosts on a port outside the project's service list: "
                   "the unusual_port rule.",
             display=f"!{_ws_local('dst')} && !(ip.dst == 224.0.0.0/4 || ipv6.dst == ff00::/8) "
                     f"&& ip.dst != 255.255.255.255 && ((tcp && !(tcp.port in {_ws_set(known_tcp)})) "
                     f"|| (udp && !(udp.port in {_ws_set(known_udp)})))",
             bpf=f"not {_bpf_local('dst')} and not dst net 224.0.0.0/4 and not dst net ff00::/8 "
                 f"and not dst host 255.255.255.255 "
                 f"and ((tcp and not {_bpf_ports('tcp', known_tcp)}) or (udp and not {_bpf_ports('udp', known_udp)}))"),
        # --- General monitoring ---
        dict(name="Device to device",
             about="Traffic that stays inside the home, between two local devices.",
             display=f"{_ws_local('src')} && {_ws_local('dst')}",
             # "net" in BPF also matches ARP, which Wireshark's ip/ipv6 fields do not.
             bpf=f"(ip or ip6) and {_bpf_local('src')} and {_bpf_local('dst')}"),
        dict(name="To or from the internet",
             about="Everything that crosses the router.",
             display=f"(ip || ipv6) && !({_ws_local('src')} && {_ws_local('dst')}) "
                     f"&& !(ip.dst == 224.0.0.0/4 || ipv6.dst == ff00::/8) && ip.dst != 255.255.255.255",
             bpf=f"(ip or ip6) and not ({_bpf_local('src')} and {_bpf_local('dst')}) "
                 f"and not dst net 224.0.0.0/4 and not dst net ff00::/8 and not dst host 255.255.255.255"),
        dict(name="Remote access services",
             about="SSH, Telnet, SMB, RDP and VNC: services that let one machine control or read another.",
             display=f"tcp.port in {_ws_set(admin)}", bpf=_bpf_ports("tcp", admin)),
        dict(name="Server names (TLS and QUIC)",
             about="The site name a device asks for when opening an encrypted connection.",
             # Wireshark decodes QUIC's handshake as TLS, so one field covers both.
             display="tls.handshake.extensions_server_name", bpf=None),
        dict(name="Broadcast and multicast",
             about="Traffic sent to every device or a group: discovery, DHCP, neighbour chatter.",
             display="eth.dst.ig == 1", bpf="ether multicast"),
        dict(name="Hide routine chatter",
             about="Everything except discovery and housekeeping (mDNS, SSDP, LLMNR, NetBIOS, DHCP, "
                   "ARP, ICMPv6, IGMP). A quieter starting view.",
             display=f"!(udp.port in {_ws_set(chatter_udp)} || arp || icmpv6 || igmp)",
             bpf=f"not ({_bpf_ports('udp', chatter_udp)} or arp or {ICMP6} or igmp)"),
    ]
    # --- This network only (config_local.py) ---
    if config.ALLOWED_DNS_RESOLVERS:
        ws = " || ".join(f"{'ipv6' if ':' in r else 'ip'}.dst == {r}" for r in config.ALLOWED_DNS_RESOLVERS)
        bpf = " or ".join(f"dst host {r}" for r in config.ALLOWED_DNS_RESOLVERS)
        f.append(dict(name="DNS not to the home resolvers",
                      about="DNS to any server other than ALLOWED_DNS_RESOLVERS, exactly as the rule checks it.",
                      display=f"(udp.dstport in {_ws_set(dns_ports)} || tcp.dstport in {_ws_set(dns_ports)}) "
                              f"&& !({ws}) && !(ip.dst == 224.0.0.0/4 || ipv6.dst == ff00::/8)",
                      bpf=f"({_bpf_ports('udp', dns_ports, 'dst')} or {_bpf_ports('tcp', dns_ports, 'dst')}) "
                          f"and not ({bpf}) and not dst net 224.0.0.0/4 and not dst net ff00::/8",
                      site=True))
    if config.PI_EXCLUDE_HOST:
        f.append(dict(name="Pi capture filter",
                      about="What the Raspberry Pi records: everything except the SSH fetch traffic.",
                      display=f"!(ip.addr == {config.PI_EXCLUDE_HOST} && tcp.port == 22)",
                      bpf=f"not (host {config.PI_EXCLUDE_HOST} and tcp port 22)", site=True))
    for item in f:
        item.setdefault("site", False)
        item["slug"] = item["name"].lower().replace(" ", "_").replace(",", "").replace("(", "").replace(")", "")
    return f


def _q(text: str) -> str:
    return text.replace('"', '\\"')


def write(filters: list[dict]) -> None:
    for site in (False, True):
        chosen = [f for f in filters if f["site"] == site]
        if not chosen:
            continue
        base = LOCAL_DIR if site else FILTERS_DIR
        ws, td = base / "wireshark", base / "tcpdump"
        ws.mkdir(parents=True, exist_ok=True)
        td.mkdir(parents=True, exist_ok=True)
        (ws / "dfilters").write_text("".join(f'"PT: {f["name"]}" {f["display"]}\n' for f in chosen))
        (ws / "dfilter_buttons").write_text("".join(
            f'"TRUE","{_q(f["name"])}","{_q(f["display"])}","{_q(f["about"])}"\n' for f in chosen))
        (ws / "cfilters").write_text("".join(f'"PT: {f["name"]}" {f["bpf"]}\n' for f in chosen if f["bpf"]))
        for f in chosen:
            if f["bpf"]:
                (td / f"{f['slug']}.bpf").write_text(f["bpf"] + "\n")
        lines = ["# Saved filters", "",
                 "Generated by `python3 scripts/filters.py` from `scripts/config.py`. Do not edit by hand.", "",
                 "Wireshark: `python3 scripts/filters.py --install`, then pick the *PacketTranslator* "
                 "profile. The filters appear under the bookmark menu (prefix `PT:`) and as toolbar buttons.", "",
                 "tcpdump: `tcpdump -r capture.pcap -F filters/tcpdump/NAME.bpf`, or live with `-i IFACE`. "
                 "The same file works for `dumpcap -f \"$(cat FILE)\"`.", ""]
        for f in chosen:
            lines += [f"## {f['name']}", "", f["about"], "", "Wireshark display filter:", "```",
                      f["display"], "```"]
            if f["bpf"]:
                lines += ["", f"tcpdump / capture filter (`tcpdump/{f['slug']}.bpf`):", "```", f["bpf"], "```"]
            else:
                lines += ["", "No capture-filter form: BPF cannot look this deep into the packet."]
            lines.append("")
        (base / "FILTERS.md").write_text("\n".join(lines))
    print(f"{len(filters)} filters -> {FILTERS_DIR}" + (f" (site-specific ones in {LOCAL_DIR})"
                                                        if any(f["site"] for f in filters) else ""))


def _count_display(pcap: Path, display: str) -> int | str:
    r = subprocess.run(["tshark", "-n", "-r", str(pcap), "-Y", display, "-T", "fields", "-e", "frame.number"],
                       capture_output=True, text=True)
    return len(r.stdout.splitlines()) if r.returncode == 0 else "ERROR: " + r.stderr.strip().splitlines()[-1]


def _count_bpf(pcap: Path, bpf: str) -> int | str:
    # tcpdump prints some packets over several lines, so write the matches out and count those.
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "match.pcap"
        r = subprocess.run(["tcpdump", "-n", "-r", str(pcap), "-w", str(out), bpf], capture_output=True, text=True)
        if r.returncode != 0:
            return "ERROR: " + r.stderr.strip().splitlines()[-1]
        return _count_display(out, "frame")


def check(filters: list[dict], pcaps: list[Path]) -> bool:
    ok = True
    for pcap in pcaps:
        print(f"\n{pcap.name}")
        for f in filters:
            shown = _count_display(pcap, f["display"])
            captured = _count_bpf(pcap, f["bpf"]) if f["bpf"] else None
            if isinstance(shown, str) or isinstance(captured, str):
                status, ok = "ERROR", False
            elif captured is None:
                status = "display only"
            elif shown == captured:
                status = "same"
            else:
                status, ok = "DIFFERENT", False
            print(f"  {f['name']:<34} wireshark {str(shown):>7}  tcpdump {str(captured if captured is not None else '-'):>7}  {status}")
            for v in (shown, captured):
                if isinstance(v, str):
                    print("     ", v)
    return ok


def install() -> None:
    PROFILE_DIR.mkdir(parents=True, exist_ok=True)
    sources = [FILTERS_DIR / "wireshark", LOCAL_DIR / "wireshark"]
    for name in ("dfilters", "dfilter_buttons", "cfilters"):
        text = "".join((s / name).read_text() for s in sources if (s / name).exists())
        target = PROFILE_DIR / name
        if target.exists() and not target.read_text() == text:
            shutil.copy(target, target.with_suffix(".bak"))
        target.write_text(text)
    print(f"Installed into Wireshark profile {PROFILE_DIR}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--check", nargs="*", type=Path, metavar="PCAP",
                        help="test the filters (default: the synthetic capture and the newest capture)")
    parser.add_argument("--install", action="store_true", help="copy into a Wireshark profile")
    args = parser.parse_args()

    filters = build()
    write(filters)
    if args.install:
        install()
    if args.check is not None:
        from parse_pcap import newest_capture
        pcaps = args.check or sorted({config.CAPTURES_DIR / "synthetic_flags.pcap", newest_capture()})
        sys.exit(0 if check(filters, pcaps) else 1)
