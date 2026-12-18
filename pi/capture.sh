#!/bin/bash
# Runs on the Raspberry Pi: record traffic into rotating pcap files.
# Settings come from capture.env beside this script, written by scripts/pi_setup.py.
set -eu
cd "$(dirname "$0")"
. ./capture.env

mkdir -p "$CAPTURE_DIR"
# -F pcap          classic pcap, the format the parser was tested on
# -b duration      start a new file every ROTATE_SECONDS
# -b files         keep only the newest MAX_FILES, so the SD card cannot fill up
# -f               capture filter; leaves out the fetch traffic between the Pi and the PC
#
# dumpcap may only be run by the wireshark group. "sg" picks that group up from
# /etc/group, so this works even if the service manager started before the user joined it.
exec sg wireshark -c "exec dumpcap -q -i '$INTERFACE' -F pcap \
    -b 'duration:$ROTATE_SECONDS' -b 'files:$MAX_FILES' \
    -f '$CAPTURE_FILTER' \
    -w '$CAPTURE_DIR/pi.pcap'"
