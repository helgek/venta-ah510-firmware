#!/usr/bin/env bash
# Converts the full Venta ESP32 flash dump into an ELF without exporting NVS.
set -euo pipefail
FIRMWARE_REL="${1:?Usage: triage.sh input/venta.bin}"
FIRMWARE="/workspace/${FIRMWARE_REL}"
OUT="/workspace/output"
mkdir -p "$OUT/extracted"
test -s "$FIRMWARE" || { echo "Firmware not found: $FIRMWARE" >&2; exit 1; }
/opt/venv/bin/python /workspace/scripts/esp32_flash_to_elf.py \
  "$FIRMWARE" --partition app0 \
  --elf "$OUT/app.elf" --manifest "$OUT/firmware_manifest.json"
test -s "$OUT/app.elf"
