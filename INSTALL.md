# Installing and running PacketTranslator

PacketTranslator records home network traffic, reduces it to a short digest, flags anything worth a look with fixed rules, and has a local language model explain the result in plain English. Nothing leaves the house: the model runs on your own GPU.

```
Raspberry Pi (dumpcap) ──► PC: parse ─► flags ─► digest ─► local LLM (Ollama) ─► explanation
      on a switch mirror port        Python, about 1 s              Qwen3 14B / Phi-4 14B
```

Only capture a network you own or have the household's permission to capture.

## 1. What you need
| Part | Tested with | Notes |
|---|---|---|
| PC with an NVIDIA GPU | RTX 4070 (12 GB), Fedora 44, driver 620 | Each 14B model needs about 10 GB of GPU memory at 8,192 context. Less memory still works, but more slowly, with part of the model on the CPU |
| Python | 3.14 (3.11 or newer works) | |
| Ollama | 0.40.16 | Runs the models locally |
| Wireshark command-line tools | `tshark` 4.6 | Used by the checks and the saved filters, not by the pipeline itself |
| Raspberry Pi (optional) | Pi on Debian 13, `dumpcap` 4.4 | Captures around the clock. Without one, use any `.pcap` file |
| Managed switch with port mirroring (optional) | Cisco Catalyst 2960 | Lets the Pi see other devices' traffic. See section 4 |

## 2. Install on the PC
```bash
git clone git@github.com:CleverleyXX/PacketTranslator_v2.git PacketTranslator
cd PacketTranslator
python3 -m pip install --user -r requirements.txt

# Wireshark tools (Fedora; on Debian/Ubuntu: sudo apt install tshark)
sudo dnf install wireshark-cli

# Ollama and the two models (about 9 GB each)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3:14b
ollama pull phi4:14b
```

Then fill in your network's settings:
```bash
cp scripts/config_local.example.py scripts/config_local.py
```
Edit `scripts/config_local.py`:
- `ALLOWED_DNS_RESOLVERS`: your router's address and your ISP's DNS servers. DNS sent anywhere else is flagged.
- `PI_EXCLUDE_HOST`: this PC's address, so the Pi doesn't record its own fetch traffic.
- `LOCAL_NETWORKS` (optional but recommended): add your home IPv6 prefix, from `ip -6 addr`. Without it, devices' public IPv6 addresses are described as internet hosts. A setting in `config_local.py` replaces the one in `config.py`, so extend the list rather than retyping it:
  ```python
  from config import LOCAL_NETWORKS as _BASE
  LOCAL_NETWORKS = _BASE + ["2601:db8:1:2::/64"]   # your prefix; the ISP can change it
  ```

`config_local.py` is never committed, because it identifies your network.

Check the install:
```bash
python3 -m unittest discover tests      # 19 tests, about 1 second, no GPU needed
```

## 3. First run, without a Pi
Record five minutes on this PC, then run the pipeline on the file:
```bash
mkdir -p captures
sudo dumpcap -i <interface> -a duration:300 -F pcap -w captures/cap_$(date +%Y%m%d_%H%M%S).pcap
sudo chown $USER: captures/*.pcap
python3 scripts/run_pipeline.py          # newest capture: parse, flags, digest, both models
```
The explanations are in `output/explain_<capture>_<model>.md`. The digest the model read is in `output/digest_<capture>.json`.

## 4. Capturing the whole network with a Pi and a mirror port
A PC only sees its own traffic. To see other devices, the Pi sits on a switch port that receives a copy of another port's traffic.

**Switch (Cisco 2960 example).** The device ports are on fa0/1 and the Pi is on fa0/3:
```
configure terminal
monitor session 1 source interface fa0/1 both
monitor session 1 destination interface fa0/3 ingress vlan 1
end
write memory
```
`ingress vlan 1` keeps the Pi reachable over SSH on the same port. Mirror more source ports with `rx` only, or packets are counted twice. The mirror port runs at 100 Mb/s, and copies above that are dropped without warning.

**Pi, once, by hand:**
```bash
sudo apt install tshark tcpdump          # answer "yes" to non-superuser capture
sudo usermod -aG wireshark $USER
sudo loginctl enable-linger $USER
sudo reboot
```
**PC:** add a `Host pi` entry to `~/.ssh/config` with the Pi's address and user, and set up key login (`ssh-copy-id pi`). Then:
```bash
python3 scripts/pi_setup.py                      # install and start the capture service (5-minute files)
python3 scripts/run_pipeline.py --fetch --new    # fetch finished files, process each new or unfinished one
```
To stop capturing: `ssh pi 'systemctl --user disable --now packet-capture'`.

## 5. Reading and grading the results
```bash
python3 scripts/review.py --grader YOURNAME      # opens a page at http://127.0.0.1:8480/
```
It shows the digest and both explanations side by side, with a grading form and a box for follow-up questions to each model. See `docs/review.md` for the blind mode and the participant mode.

Other tools:
```bash
python3 scripts/scorecard.py             # automatic checks -> output/scorecard_auto.csv
python3 scripts/graphs.py                # report graphs -> output/graphs/
python3 scripts/anonymize.py             # anonymized copies before anything is shared
python3 scripts/filters.py --install     # saved filters as a Wireshark profile
```

## 6. Troubleshooting
| Symptom | Cause and fix |
|---|---|
| `TRUNCATED` after a model run | The reply hit `LLM_MAX_OUTPUT_TOKENS` (1,600), or the prompt didn't fit. The budget check trims the digest first. If it still happens, raise the reply cap in `config.py` |
| Slow runs, `gpu_percent` below 100 in `logs/llm_runs.csv` | Other programs are holding GPU memory (browsers, chat apps). Close them, or use a smaller context |
| `Could not reach pi` | SSH key not loaded: `ssh-add ~/.ssh/id_ed25519` |
| Pi files only show broadcasts | The mirror isn't set up, or the devices aren't on a mirrored port. Check `show monitor session 1` |
| `Ollama did not answer` in the review page | Start Ollama: `systemctl start ollama` or `ollama serve` |
| Permission denied on a file in `output/` | It was written with sudo. `sudo chown -R $USER: output/` |

## 7. Settings worth knowing (`scripts/config.py`)
| Setting | Value | Why |
|---|---|---|
| `LLM_MODELS` | `qwen3:14b`, `phi4:14b` | The two models compared |
| `LLM_NUM_CTX` | 8,192 | Largest size that stays fully on a 12 GB GPU (`docs/context_limits.md`) |
| `LLM_MAX_OUTPUT_TOKENS` | 1,600 | Room for a reply covering 10 flags |
| `LLM_TEMPERATURE`, `LLM_SEED` | 0, 480 | Repeatable output for grading |
| `FLAG_MAX_PER_RULE`, `FLAG_MAX_TOTAL` | 10, 10 | Keep a noisy capture from flooding the prompt |
| `TOP_N_SERVICES` | 10 | Long service lists are summed into one "Other" entry |
| `CAPTURE_ROTATE_SECONDS` | 300 | Length of each Pi capture file |
