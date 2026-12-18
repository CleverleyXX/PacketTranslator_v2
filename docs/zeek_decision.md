# Zeek vs. tshark: decision

**Decision (2026-11-29): Zeek is not used in the pipeline.** The project's own parser, checked against tshark, stays the only parsing stage. `scripts/compare_zeek.py` is kept so the comparison can be rerun.

## What was compared
Zeek 6.0.4 and tshark 4.6 on the same captures as the parser (`scripts/check_flows.py`, `scripts/compare_zeek.py`).

### 1. Do the tools agree on the traffic? (2026-11-16)
| Capture | Conversations | Packets in them | Parser | tshark | Zeek |
|---|---|---|---|---|---|
| PC 11-03 19:13 | 62 | 11,053 | 0.13 s | 0.22 s | 0.29 s |
| PC 07-24 21:21 | 380 | 146,046 | 1.55 s | 1.82 s | 0.43 s |
| Pi 11-16 22:23 | 160 | 968 | 0.03 s | 0.11 s | 0.24 s |
| Synthetic test | 173 | 441 | 0.01 s | 0.09 s | 0.22 s |

All three found the same TCP and UDP conversations with the same packet counts in every capture. Zeek has about 0.2 s of start-up cost, then it is the fastest on large captures. Parsing is under 5% of a pipeline run either way, because the LLM takes the rest.

### 2. Does Zeek's own detection add anything? (2026-11-29)
The synthetic capture has seven planted events with a known answer (see `tests/test_pipeline.py`).

| Detector | Events found |
|---|---|
| Project flag rules (`flags.py`) | 7 of 7, and the slow scan correctly not flagged |
| Zeek, default `local` policy | 0 of 7 (only a capture-loss notice) |
| Zeek, `local` + `misc/scan` | 1 of 7: the port scan |

Zeek missed the local sweep (15 hosts, below its threshold of 25), Telnet, HTTP, TCP 4444 to the internet, DNS to an outside server, and the internet fan-out. Its scan script is deprecated in 6.0 and removed in 6.1. The replacement is an outside package (`ncsa/bro-simple-scan`). On the large real capture the `local` policy raised no notices.

## Why not use it
- **No accuracy gain.** Conversations and packet counts match the parser exactly.
- **No detection gain.** The project's rules found 7 of 7 events. Zeek, out of the box, found 0 (1 with a deprecated script).
- **Cost.** Zeek is another dependency to install on the Pi (it is not in the Fedora or Debian base repos), and its logs would need their own conversion into the digest.
- **Context budget.** Zeek's extra detail (TLS certificates, full DNS answers, HTTP requests) would make the digest bigger. Already at 6,144 tokens, the digest has to shrink, not grow (see `docs/context_limits.md`).

## What was given up
Zeek records things the parser does not: full DNS answers (`dns.log`), TLS certificates (`x509.log`), HTTP requests (`http.log`) and protocol oddities (`weird.log`). The parser already records the TLS server name (SNI) and DNS query names, which cover the main use: naming the services behind encrypted traffic. If deeper protocol detail is needed later, Zeek's `dns.log` and `ssl.log` are the first logs to add.

A side finding: Zeek's `weird.log` caught that the synthetic capture's DNS packets have a wrong UDP length field (`UDP_datagram_length_mismatch`). The parser does not read that field, so its results are unaffected. The fix is to set `ulen` in `scripts/make_synthetic_capture.py`.
