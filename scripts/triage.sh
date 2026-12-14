#!/usr/bin/env bash
# BLOCKING TEMPLATE: replace with validated Venta AH510 ESP32 extraction.
# Must create /workspace/output/app.elf from the firmware image.
set -euo pipefail
FIRMWARE_REL="${1:?Usage: triage.sh input/firmware.bin}"
FIRMWARE="/workspace/${FIRMWARE_REL}"
OUT="/workspace/output"
mkdir -p "$OUT/extracted"
test -s "$FIRMWARE" || { echo "Firmware not found: $FIRMWARE" >&2; exit 1; }
echo "TODO: implement and validate ESP32 image/partition extraction for this device." >&2
echo "A raw .bin is not an ELF; no Ghidra analysis will be started without app.elf." >&2
exit 2
