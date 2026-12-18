# Saved Wireshark and tcpdump filters

The full list, with every filter written out, is `filters/FILTERS.md`, which `scripts/filters.py` generates. This page covers how the set was built and tested.

## How to use it
```bash
python3 scripts/filters.py             # regenerate the files from config.py
python3 scripts/filters.py --install   # add a "PacketTranslator" profile to Wireshark
python3 scripts/filters.py --check     # test against the synthetic and newest captures
python3 scripts/filters.py --check captures/*.pcap

tcpdump -r capture.pcap -F filters/tcpdump/connection_attempts_syn.bpf
tcpdump -i eth0 -F filters/tcpdump/dns_to_outside_servers.bpf      # live, on the Pi
```
In Wireshark, choose **Edit > Configuration Profiles > PacketTranslator**. The display filters appear in the bookmark menu (prefix `PT:`) and as toolbar buttons, and the capture filters in the capture options.

## Files
| File | Contents |
|---|---|
| `filters/wireshark/dfilters` | Display filters (Wireshark's saved-filter format) |
| `filters/wireshark/dfilter_buttons` | The same filters as toolbar buttons |
| `filters/wireshark/cfilters` | Capture (BPF) filters |
| `filters/tcpdump/*.bpf` | One capture filter per file, for `tcpdump -F` or `dumpcap -f` |
| `filters/FILTERS.md` | Every filter, with what it shows |
| `filters/local/` | The same files for filters that contain this network's addresses (allowed resolvers, the Pi's exclusion). Gitignored |

## The set
15 general filters plus 2 site-specific ones. 11 of the general filters (plus both site-specific ones) have both a Wireshark and a tcpdump form. The other 4 need protocol decoding that BPF cannot do, so they exist only for Wireshark.

| Filter | Tied to flag rule | tcpdump form |
|---|---|---|
| Plaintext services | `plaintext_protocol` | Yes |
| Plaintext protocols, any port | `plaintext_protocol` | No |
| Credentials in the clear | | No |
| DNS to outside servers | `unexpected_dns_resolver` | Yes |
| DNS errors | | Yes |
| Connection attempts (SYN) | `port_scan`, `local_sweep` | Yes |
| Refused connections | `port_scan` | Yes |
| Unanswered connection attempts | "No reply was seen" | No |
| Uncommon ports to the internet | `unusual_port` | Yes |
| Device to device | `local_sweep` | Yes |
| To or from the internet | `internet_fan_out` | Yes |
| Remote access services | | Yes |
| Server names (TLS and QUIC) | | No |
| Broadcast and multicast | | Yes |
| Hide routine chatter | | Yes |
| DNS not to the home resolvers (site) | `unexpected_dns_resolver`, exactly | Yes |
| Pi capture filter (site) | What `pi/capture.sh` records | Yes |

Ports and address ranges come from `config.py` (`PLAINTEXT_SERVICES`, `PORT_SERVICE_MAP`, `DNS_PORTS`, `SHARED_LOCAL_NETWORKS`), so if a rule's settings change, regenerating the filters keeps them in step. Each flag in a digest still carries its own exact filter for that one finding. These saved filters are the broader views around it.

The filters are committed, so they leave out any range added in `config_local.py`, such as the home IPv6 prefix. In these broader views, a home device's public IPv6 address still counts as internet. Flags and digests use the full list.

## Testing
`--check` runs every display filter through `tshark` and every capture filter through `tcpdump`. Where a filter has both forms, they must select exactly the same number of packets.

**Result on 5 captures** (synthetic, Pi 11-16, PC 11-03 19:13, PC 11-03 19:31, and the 146,354-packet PC 07-24): every filter was accepted, and **all 13 paired filters selected the same packets in Wireshark and tcpdump on every capture.**

Getting there found four differences between BPF and Wireshark, which are now handled in the generator and worth knowing when writing filters by hand:
1. **BPF's `tcp[...]` only reads IPv4.** The SYN filter matched 2 packets in tcpdump against 56 in Wireshark on the Pi capture, because the rest were IPv6. IPv6 TCP flags are now read by offset (`ip6[53]`). Packets with IPv6 extension headers are still missed by the tcpdump form.
2. **BPF's `net` also matches ARP.** "Device to device" picked up 35 extra ARP packets in tcpdump. It now starts with `(ip or ip6)`.
3. **BPF's `icmp6` misses ICMPv6 behind a hop-by-hop header**, which multicast listener reports use: 420 packets on the Pi capture. These are now matched explicitly.
4. **Wireshark 4.6 needs commas in sets** (`tcp.port in {20, 21}`). The older space-separated form is rejected. Also, `quic.tag.sni` does not exist: Wireshark decodes QUIC's handshake as TLS, so `tls.handshake.extensions_server_name` covers both.

## What the filters found in existing captures
- Pi 11-16: 61 packets of plaintext service traffic, all SNMP, and 43 connection attempts that were sent again because nothing answered.
- PC 07-24: 126 TLS/QUIC server names, and 4 plaintext-protocol packets.
- Synthetic: the Telnet session shows up under "Credentials in the clear", as it should.
