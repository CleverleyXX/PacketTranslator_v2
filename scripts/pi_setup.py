"""Install or update the capture service on the Raspberry Pi, then show its status.

Needs once, by hand on the Pi (the only steps that need its sudo password):
    sudo apt install tshark tcpdump     # answer "yes" to non-superuser capture
    sudo usermod -aG wireshark $USER
    sudo loginctl enable-linger $USER   # keeps the capture running with nobody logged in

Usage: python3 scripts/pi_setup.py
"""
import subprocess
import sys

import config

HOST = config.PI_SSH_HOST
PI_FILES = config.PROJECT_ROOT / "pi"


def ssh(command: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["ssh", "-o", "BatchMode=yes", HOST, command],
                          text=True, capture_output=True, check=check)


def main() -> None:
    if ssh("command -v dumpcap", check=False).returncode != 0:
        sys.exit("dumpcap is not installed on the Pi. See the steps at the top of this file.")
    if ssh("dumpcap -D", check=False).returncode != 0:
        sys.exit("The Pi user cannot capture yet. Add it to the wireshark group, "
                 "then reboot the Pi so the new group takes effect.")

    capture_filter = (f"not (host {config.PI_EXCLUDE_HOST} and tcp port 22)"
                      if config.PI_EXCLUDE_HOST else "")
    env = "\n".join([
        f'INTERFACE="{config.PI_INTERFACE}"',
        f'CAPTURE_DIR="$HOME/{config.PI_CAPTURE_DIR}"',
        f'ROTATE_SECONDS="{config.CAPTURE_ROTATE_SECONDS}"',
        f'MAX_FILES="{config.PI_MAX_FILES}"',
        f'CAPTURE_FILTER="{capture_filter}"',
    ]) + "\n"

    install = config.PI_INSTALL_DIR
    ssh(f"mkdir -p {install} .config/systemd/user")
    subprocess.run(["rsync", "-a", str(PI_FILES / "capture.sh"), f"{HOST}:{install}/"], check=True)
    subprocess.run(["rsync", "-a", str(PI_FILES / "packet-capture.service"),
                    f"{HOST}:.config/systemd/user/"], check=True)
    subprocess.run(["ssh", "-o", "BatchMode=yes", HOST, f"cat > {install}/capture.env"],
                   input=env, text=True, check=True)

    ssh("systemctl --user daemon-reload && systemctl --user enable packet-capture.service "
        "&& systemctl --user restart packet-capture.service")
    status = ssh("sleep 2; systemctl --user is-active packet-capture.service; "
                 "loginctl show-user $USER -p Linger; "
                 f"ls -1 {config.PI_CAPTURE_DIR} 2>/dev/null | tail -3", check=False)
    print(status.stdout.strip())
    if "Linger=no" in status.stdout:
        print("Note: lingering is off, so the capture stops when the last SSH session ends "
              "and will not start at boot. Run on the Pi: sudo loginctl enable-linger $USER")


if __name__ == "__main__":
    main()
