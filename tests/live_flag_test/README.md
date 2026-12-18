# Live flag test

Scripts that send planned traffic from a laptop, to check the flag rules on a live network. Use them only on a network you own or have permission to test.

| Script | Status |
|---|---|
| `stage_flag_events.ps1` | Ran on 2026-12-13. Two expected answers in it are wrong: DNS to the Pi should be flagged (it says `NO`), and Telnet and FTP should give one flag each (it says `MAYBE`) |
| `stage_flag_events_v2.ps1` | Corrected copy that also covers `local_sweep`, `internet_fan_out` and `unusual_port`. Ran overnight on 2026-12-13 to 14 |
| `../../scripts/traffic_generator.py` | Python version of all rules. Raised every expected flag in an isolated test network, not yet used on the live one |

The addresses in the PowerShell scripts are examples. Give your own with `-Target` and `-PiIP`.

## Result, 2026-12-13
Counted from the captured traffic, not from the laptop's log:

| Event | Seen | Flagged |
|---|---|---|
| Port scan, 25 ports | 5 | 5 |
| DNS lookup to the project PC | 5 | 5 |
| DNS lookup to the Pi | 5 | 5 |
| HTTP on port 8080 | 5 | 5 |
| Telnet and FTP | 3 | 3 |
| Near miss: 10 ports, where the rule needs 15 | 5 | 0, as intended |

`local_sweep`, `internet_fan_out` and `unusual_port` were not part of this test.

## Result, overnight 2026-12-13 to 14
Five rounds covering all six rules: 40 of 40 events flagged, and 0 of 15 near misses flagged. The laptop's log matched every event.

The events were built to set off the rules, so this shows the rules work on a live network, not that the tool catches real attackers.
