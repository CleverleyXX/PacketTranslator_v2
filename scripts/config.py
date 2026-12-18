"""Project-wide settings. Every path and tunable the pipeline uses lives here."""
from pathlib import Path

# --- Paths ---
PROJECT_ROOT = Path(__file__).resolve().parent.parent
CAPTURES_DIR = PROJECT_ROOT / "captures"
OUTPUT_DIR = PROJECT_ROOT / "output"
LOGS_DIR = PROJECT_ROOT / "logs"
RUNS_DIR = PROJECT_ROOT / "runs"  # exact input and output of every LLM run (run_record.py)

# --- Capture ---
CAPTURE_INTERFACE = "enp42s0"
CAPTURE_ROTATE_SECONDS = 300
CAPTURE_GLOB = "*.pcap*"  # matches .pcap and .pcapng

# --- Raspberry Pi capture ---
# The Pi records traffic and this PC fetches the finished files over SSH.
# PI_SSH_HOST is a Host entry in ~/.ssh/config, so no address or username lives here.
PI_SSH_HOST = "pi"
PI_INTERFACE = "eth0"
PI_INSTALL_DIR = "packet-capture"   # relative to the Pi user's home
PI_CAPTURE_DIR = "captures"         # relative to the Pi user's home
# Rotation keeps this many files on the Pi; older ones are deleted. 288 is one day.
PI_MAX_FILES = 288
# This PC's address, left out of Pi captures so fetching files is not recorded as
# traffic. Site-specific, so set it in config_local.py. Empty captures everything.
PI_EXCLUDE_HOST = ""

# --- Parsing ---
# A flow that goes quiet this long is closed; its next packet starts a new flow.
FLOW_IDLE_TIMEOUT_SECONDS = 120
# Stop buffering a TLS handshake for SNI after this many bytes.
TLS_SNI_BUFFER_LIMIT = 16384
# Address ranges counted as "local" devices rather than internet hosts.
LOCAL_NETWORKS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
]
# The ranges above without any config_local.py additions. The saved filters are committed,
# so they use this list and never contain the home's own IPv6 prefix.
SHARED_LOCAL_NETWORKS = list(LOCAL_NETWORKS)

# --- Digest ---
TOP_N_TALKERS = 10
TOP_N_FLOWS = 15
TOP_N_PORTS = 10
TOP_N_DOMAINS = 15
TOP_N_DNS_QUERIES = 30
# Services listed by name in the digest; the rest are summed into one "Other" entry.
TOP_N_SERVICES = 10

# --- Flags ---
# Unencrypted services and how serious each is. SMTP and IMAP are left out because
# they can upgrade to TLS on the same port, which flow data cannot see.
PLAINTEXT_SERVICES = {
    "FTP": "medium",
    "FTP-data": "medium",
    "Telnet": "medium",
    "TFTP": "medium",
    "SNMP": "low",
    "HTTP": "low",
    "HTTP-alt": "low",
}
DNS_PORTS = [53, 853]
# Resolvers devices are expected to use. Real addresses identify the network, so they
# belong in config_local.py. While this is empty, every DNS server gets flagged.
ALLOWED_DNS_RESOLVERS = []
# Scan and fan-out rules count distinct targets inside a sliding window of this length.
FLAG_WINDOW_SECONDS = 60
FLAG_PORT_SCAN_MIN_PORTS = 15
FLAG_LOCAL_SWEEP_MIN_HOSTS = 10
FLAG_INTERNET_FANOUT_MIN_HOSTS = 60
# Limits that keep a noisy capture from flooding the LLM's context.
FLAG_MAX_PER_RULE = 10
FLAG_MAX_LISTED_VALUES = 10
# Cap on flags across all rules, kept by severity and then bytes; the rest are counted in
# flags_omitted. Measured 2026-12-08 on whole-network captures: about 350 tokens per flag
# (prompt + reply) for Qwen3, so about 14 fit in 8,192. 10 leaves room for busy digests.
FLAG_MAX_TOTAL = 10

# --- LLM ---
OLLAMA_URL = "http://127.0.0.1:11434"
# Models compared in the benchmark. Names are Ollama tags.
LLM_MODELS = ["qwen3:14b", "phi4:14b"]
# Ollama's default context on a 12 GB card is 4096 tokens, too tight for a digest plus
# the reply. Measured 2026-11-29 (docs/context_limits.md): both 14B models stay fully on
# the GPU at full speed up to 8192; from 10240 they spill onto the CPU and slow down
# (to about half speed at 12288). Runs graded against each other must use the same size.
# Raised from 6144 on 2026-12-08: free in speed, and leaves room for whole-network captures.
LLM_NUM_CTX = 8192
LLM_MAX_OUTPUT_TOKENS = 1600  # raised from 1200 on 2026-12-08: Qwen3 hit 1200 on the 8-flag synthetic digest
# Fixed temperature and seed so reruns of the same digest are comparable when grading.
LLM_TEMPERATURE = 0
LLM_SEED = 480
# Qwen3 can "think" before answering and Phi-4 cannot, so it is off to compare like with like.
LLM_THINK = False
LLM_TIMEOUT_SECONDS = 600

# Service label by server port, used when nothing better identifies a flow.
PORT_SERVICE_MAP = {
    ("TCP", 20): "FTP-data",
    ("TCP", 21): "FTP",
    ("TCP", 22): "SSH",
    ("TCP", 23): "Telnet",
    ("TCP", 25): "SMTP",
    ("UDP", 53): "DNS",
    ("TCP", 53): "DNS",
    ("UDP", 67): "DHCP",
    ("UDP", 68): "DHCP",
    ("UDP", 69): "TFTP",
    ("TCP", 80): "HTTP",
    ("UDP", 123): "NTP",
    ("UDP", 137): "NetBIOS",
    ("TCP", 139): "NetBIOS",
    ("TCP", 143): "IMAP",
    ("UDP", 161): "SNMP",
    ("TCP", 443): "HTTPS",
    ("UDP", 443): "QUIC",
    ("TCP", 445): "SMB",
    ("TCP", 465): "SMTPS",
    ("UDP", 500): "IPsec",
    ("TCP", 587): "SMTP",
    ("TCP", 853): "DNS-over-TLS",
    ("TCP", 993): "IMAPS",
    ("UDP", 1900): "SSDP",
    ("TCP", 3389): "RDP",
    ("UDP", 3478): "STUN",
    ("UDP", 4500): "IPsec",
    ("UDP", 5353): "mDNS",
    ("UDP", 5355): "LLMNR",
    ("TCP", 8080): "HTTP-alt",
    ("TCP", 8443): "HTTPS-alt",
}

# --- Site-specific overrides ---
# Gitignored. Copy config_local.example.py to config_local.py and fill it in.
try:
    from config_local import *  # noqa: F401,F403
except ModuleNotFoundError:
    pass
