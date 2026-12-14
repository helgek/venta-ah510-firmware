# Venta AH510 firmware analysis

This branch contains a prototype autonomous ESP32 reverse-engineering pipeline using GitHub Actions, Docker, Ghidra, pyghidra-mcp and the OpenAI Responses API.

## Firmware format observed in the supplied sample

The supplied `venta.bin` was examined locally and was **not uploaded to this public repository**. It is a 4 MiB ESP32 flash image. The partition table identifies `app0` at `0x10000` (0x1E0000 bytes), `app1` at `0x1F0000` (empty), NVS at `0x9000`, EEPROM at `0x3D0000`, and SPIFFS at `0x3D8000`. The active app image has Xtensa ESP32 load segments and entry point `0x40085570`; app metadata identifies ESP-IDF `v3.3.5`.

The triage step now parses the partition table, validates the application image checksum and creates an ELF32/Xtensa executable from the app0 segments. It deliberately does not export or print NVS, EEPROM or SPIFFS contents.

A first strings-only pass over the app partition finds an embedded web UI titled **Venta LWx5**, Wi-Fi configuration and firmware-update pages, and API route strings including `/api/data`, `/api/wifi`, `/api/btn`, `/api/upd`, `/api/telemetry`, `/api/update`, `/api/wifi_scan`, `/api/firmware`, `/api/wifi_credentials` and `/api/cloud_settings`. Azure IoT/MQTT-related library strings are also present. These are leads from embedded strings, not yet proof that every endpoint or cloud feature is active at runtime; call-graph/decompilation work is needed to confirm behavior.

## Branch layout

- `Dockerfile` — Ubuntu 24.04, Java 21, Ghidra 11.3.1 and Python analyzer environment.
- `.github/workflows/analyze-openai.yml` — GitHub Actions entry point.
- `scripts/esp32_flash_to_elf.py` — full-flash parser and ELF32/Xtensa converter.
- `scripts/triage.sh` — app0 extraction and conversion adapter.
- `scripts/openai_agent.py` — autonomous OpenAI Responses API / Ghidra MCP controller.
- `requirements-agent.txt` — OpenAI and MCP client packages.
- `Dockerfile.additions` — optional additions for an existing analyzer image.

Ghidra 11 includes native Xtensa processor support; no third-party Xtensa processor module is required for this baseline. The generated ELF still needs validation in the exact Docker/Ghidra environment before the pipeline can be considered production-ready.

## Setup

1. Keep this branch as a review branch; `main` is unchanged.
2. Add GitHub Actions secret `OPENAI_API_KEY` under Settings → Secrets and variables → Actions. Never commit the key.
3. Optionally set Actions variables `OPENAI_MODEL` and `OPENAI_REASONING_EFFORT`. Defaults are `gpt-6.3-astra` and `max`; verify API model availability for your project.
4. The workflow expects a firmware `.bin` under `input/`. Do not commit the supplied full-flash dump to this public repository: it contains an NVS partition that may store Wi-Fi credentials and other device-specific secrets.
5. For a first run, use a sanitized test image or arrange private storage and a secure workflow download step. The workflow has not yet been run against this repository.

## Agent behavior and limits

The controller discovers MCP tools at runtime but exposes only an allowlist of Ghidra analysis and annotation tools. It has no arbitrary shell, filesystem, network or project-deletion tool. Local functions write evidence notes and the final Markdown report. Budgets are configurable with `MAX_TOOL_CALLS`, `MAX_TURNS`, `MAX_RUNTIME_SECONDS` and `MAX_TOOL_OUTPUT_CHARS`.

The workflow uploads reports, extracted ELF, manifest, logs and the Ghidra project as a 30-day Actions artifact. The current controller records a Responses API response ID and ELF hash, but does not restore a matching Ghidra project and resume analysis across separate GitHub runs.

API usage is billed separately from a ChatGPT subscription. Check API model access, data controls and retention settings for your OpenAI organization before sending firmware or decompiled code.

## Security note

This repository is public by choice. Anyone may be able to read committed firmware, extracted content, reports and workflow artifacts. Never commit API keys, credentials, private device data or firmware you are not authorized to disclose. Use private storage for confidential firmware and analysis output.
