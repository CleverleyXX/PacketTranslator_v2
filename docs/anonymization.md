# Anonymization

Digests and explanations from real captures contain the household's device addresses, the internet hosts they talk to, and the names of the sites they visit. Outside participants must never see those. `scripts/anonymize.py` replaces them before anything leaves the household.

## How to use it
```bash
python3 scripts/anonymize.py                 # every digest + its explanations -> output/anon/
python3 scripts/anonymize.py output/digest_X.json
python3 scripts/scorecard.py --sheet NAME    # grading sheet; the blind copies are anonymized automatically
```
`scorecard.py --sheet` now writes, to `output/blind/`, the anonymized explanations as `<capture>_A.md` and `<capture>_B.md`, plus the anonymized digest each was written from (`<capture>_digest.json`), so graders can do sections A to D without seeing real data.

**The key** that undoes the anonymization is `output/anon/mapping.json`. It is reused on every run, so the same device keeps the same label across captures and graders. It must stay on this machine (`output/` is gitignored). Never share it.

## What is replaced
| Item | Becomes | Why this form |
|---|---|---|
| Local IPv4 (the ranges in `config.LOCAL_NETWORKS`) | `10.200.N.x`: each real /24 gets its own N, and the last number is kept | Local stays local, the router stays `.1`, broadcast stays `.255`, and devices on the same subnet stay together |
| Internet IPv4 | `198.18.0.1`, `198.18.0.2`, ... in order of first appearance | A range reserved for testing. Still counts as "internet" |
| IPv6 | link-local `fe80::N`, unique-local `fd00::N`, global `2001:db8::N` | Keeps the scope |
| MAC addresses | `02:00:00:00:00:NN` | |
| Domain names | `domainN.example`, with anything in front of it becoming `hN.domainN.example` | Hosts under the same site stay grouped. Subdomains are dropped entirely, because they can carry locations, ISP codes or account names |
| Reverse-DNS names (`x.in-addr.arpa`) | Rebuilt from the anonymized address | Otherwise the real address shows backwards |

**Kept unchanged:** multicast, broadcast, loopback and unspecified addresses; addresses and names reserved for examples (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `*.example`, `*.test`, `*.invalid`), so the synthetic capture is left as it is; ports, packet and byte counts, durations and times.

**Not removed: times.** The capture start and end times show when the household was active. Edit them by hand if that matters for a participant.

## What it guarantees, and how that was checked
- **Wireshark filters stay valid and copied exactly.** An address is replaced the same way inside a filter as everywhere else. The automatic scorecard gives the same results on the anonymized copies as on the originals, for all 8 explanations (filters copied exactly, headings, numbers checked, unsupported numbers, unknown addresses).
- **Nothing original remains.** Every original address and name in the mapping was searched for in every file in `output/anon/`, and none were found.
- **Scope is preserved.** Each address keeps its `local`/`internet`/`multicast`/`broadcast` label under the project's own `address_scope()`.
- `tests/test_anonymize.py` (7 tests) locks this in: no originals left, scope unchanged, router/broadcast/multicast recognisable, the same label everywhere, site grouping and reverse-DNS kept, the mapping reused on reload, and unknown names reported.

## Limits: check by hand
- Text is replaced by pattern. A model that rewrites a name in its own words ("the Google video servers") will not be caught. The script lists any leftover domain-like text as `CHECK ...` warnings, but plain-language references can only be found by reading.
- A name the model invented, which is not in the digest, is reported as a warning, not replaced.
- Byte counts and timing patterns are kept, because grading needs them. Someone who already knows the household could still recognise its activity from them.
