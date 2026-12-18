"""Copy finished capture files from the Raspberry Pi into captures/.

The Pi's newest file is still being written, so it is skipped until the next rotation.
Files already fetched are not copied again.

Usage: python3 scripts/fetch_captures.py
"""
import subprocess
import sys

import config

HOST = config.PI_SSH_HOST


def main() -> None:
    listing = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", HOST, f"ls -1t {config.PI_CAPTURE_DIR}/ 2>/dev/null; true"],
        text=True, capture_output=True)
    if listing.returncode != 0:
        sys.exit(f"Could not reach {HOST}: {listing.stderr.strip()}")
    finished = [name for name in listing.stdout.split()[1:] if name.endswith(".pcap")]
    if not finished:
        print("No finished captures on the Pi yet.")
        return

    config.CAPTURES_DIR.mkdir(exist_ok=True)
    before = {p.name for p in config.CAPTURES_DIR.iterdir()}
    subprocess.run(
        ["rsync", "-a", "--files-from=-", f"{HOST}:{config.PI_CAPTURE_DIR}/", str(config.CAPTURES_DIR)],
        input="\n".join(finished) + "\n", text=True, check=True)
    new = sorted(set(finished) - before)
    print(f"{len(new)} new of {len(finished)} finished captures on the Pi -> {config.CAPTURES_DIR}")
    for name in new[-5:]:
        print(f"  {name}")


if __name__ == "__main__":
    main()
