"""Generate test traffic for every flag rule, at random times. Runs on a separate laptop.

Standalone: needs only Python 3, not the rest of the project. The laptop can be on Wi-Fi.
Two unused address ranges must first be routed to the Pi, so that the packets cross the
mirrored switch port. The Pi does not forward them, so they go no further.

    Linux:    sudo ip route add 10.99.99.0/24 via PI ; sudo ip route add 198.51.100.0/24 via PI
    macOS:    sudo route add -net 10.99.99.0/24 PI ; sudo route add -net 198.51.100.0/24 PI
    Windows:  route add 10.99.99.0 mask 255.255.255.0 PI        (as Administrator)
              route add 198.51.100.0 mask 255.255.255.0 PI
These routes disappear when the laptop restarts.

Usage: python3 traffic_generator.py PI_ADDRESS [--hours 8] [--each 5]
       python3 traffic_generator.py PI_ADDRESS --now     # one of each event, about 2 minutes

Events are at least 6 minutes apart, so no 5-minute capture holds two. What ran and when
goes to traffic_log_*.csv and not to the screen: open it only after the flags are recorded.
"""
import argparse
import csv
import platform
import random
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta

SLOT_SECONDS = 360           # longer than one 300-second capture file
SWEEP_NET = "10.99.99."      # private, unused: counts as local
OUTSIDE_NET = "198.51.100."  # reserved for documentation (RFC 5737): counts as internet
UNUSUAL_PORTS = [1337, 4321, 4444, 5555, 6667, 8333, 9001, 31337]


def tcp(host: str, port: int, payload: bytes = b"") -> None:
    """Try one connection. Refused or unanswered is fine: the attempt is the event."""
    try:
        with socket.create_connection((host, port), timeout=2) as s:
            if payload:
                s.sendall(payload)
                s.settimeout(2)
                s.recv(1024)
    except OSError:
        pass


def many(targets: list[tuple[str, int]]) -> None:
    with ThreadPoolExecutor(20) as pool:
        list(pool.map(lambda t: tcp(*t), targets))


def port_scan(pi: str) -> str:
    first, count = random.randrange(10000, 20000), random.randint(20, 60)
    many([(pi, p) for p in range(first, first + count)])
    return f"{pi} ports {first}-{first + count - 1}"


def local_sweep(pi: str) -> str:
    count = random.randint(12, 40)
    many([(f"{SWEEP_NET}{i}", 443) for i in range(1, count + 1)])
    return f"{count} hosts in {SWEEP_NET}0/24"


def internet_fan_out(pi: str) -> str:
    count = random.randint(70, 120)
    many([(f"{OUTSIDE_NET}{i}", 443) for i in range(1, count + 1)])
    return f"{count} hosts in {OUTSIDE_NET}0/24"


def outside_dns(pi: str) -> str:
    server = f"{OUTSIDE_NET}253"
    for name in ("example.com", "example.org", "example.net"):
        question = b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0"
        query = struct.pack("!6H", random.randrange(65536), 0x0100, 1, 0, 0, 0) + question + b"\0\1\0\1"
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(query, (server, 53))
        time.sleep(0.5)
    return server


def http(pi: str) -> str:
    tcp(pi, 80, b"GET / HTTP/1.0\r\n\r\n")
    return f"{pi}:80"


def telnet(pi: str) -> str:
    tcp(pi, 23)
    return f"{pi}:23"


def unusual_port(pi: str) -> str:
    port = random.choice(UNUSUAL_PORTS)
    tcp(f"{OUTSIDE_NET}250", port)
    return f"{OUTSIDE_NET}250:{port}"


# event -> the flag it should raise
EVENTS = {
    port_scan: "port_scan",
    local_sweep: "local_sweep",
    internet_fan_out: "internet_fan_out",
    outside_dns: "unexpected_dns_resolver",
    http: "plaintext_protocol (HTTP)",
    telnet: "plaintext_protocol (Telnet)",
    unusual_port: "unusual_port",
}


def check_setup(pi: str) -> None:
    try:
        socket.create_connection((pi, 22), timeout=5).close()
    except OSError as e:
        sys.exit(f"Cannot reach the Pi at {pi}: {e}. Is the laptop on the home network?")
    if platform.system() != "Linux":
        print("Make sure both routes are in place (see the top of this file).")
        return
    for net in (SWEEP_NET, OUTSIDE_NET):
        route = subprocess.run(["ip", "route", "get", f"{net}1"], text=True, capture_output=True).stdout
        if f"via {pi} " not in route:
            sys.exit(f"Missing route. Run: sudo ip route add {net}0/24 via {pi}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("pi", help="the Pi's IPv4 address")
    parser.add_argument("--hours", type=float, default=8)
    parser.add_argument("--each", type=int, default=5, help="how many times each event runs")
    parser.add_argument("--now", action="store_true", help="one of each, 15 seconds apart")
    args = parser.parse_args()
    check_setup(args.pi)

    start = datetime.now()
    if args.now:
        plan = [(start + timedelta(seconds=15 * i), e) for i, e in enumerate(EVENTS)]
    else:
        events = [e for e in EVENTS for _ in range(args.each)]
        slots = int(args.hours * 3600 // SLOT_SECONDS)
        if slots < len(events):
            sys.exit(f"{len(events)} events need at least {len(events) * SLOT_SECONDS / 3600:.1f} hours.")
        random.shuffle(events)
        first = start + timedelta(seconds=random.uniform(0, SLOT_SECONDS))
        plan = [(first + timedelta(seconds=slot * SLOT_SECONDS), e)
                for slot, e in zip(sorted(random.sample(range(slots), len(events))), events)]

    log_name = f"traffic_log_{start:%Y%m%d_%H%M%S}.csv"
    with open(log_name, "w", newline="") as f:
        log = csv.writer(f)
        log.writerow(["started", "ended", "expected_flag", "target"])
        f.flush()
        print(f"{len(plan)} events planned, finished by {start + timedelta(hours=args.hours):%a %H:%M}."
              if not args.now else "Running one of each event now.")
        print(f"Log: {log_name}. Keep the laptop awake. Ctrl+C stops.")
        for when, event in plan:
            time.sleep(max(0, (when - datetime.now()).total_seconds()))
            began = datetime.now()
            target = event(args.pi)
            log.writerow([began.isoformat(timespec="seconds"),
                          datetime.now().isoformat(timespec="seconds"), EVENTS[event], target])
            f.flush()
    print("Done.")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nStopped. Events already run are in the log.")
