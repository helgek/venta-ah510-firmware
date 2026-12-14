# Venta AH510 firmware analysis

This branch contains a **prototype scaffold** for an autonomous ESP32 firmware reverse-engineering pipeline using GitHub Actions, Docker, Ghidra, pyghidra-mcp and the OpenAI Responses API.

## Branch layout

- `.github/workflows/analyze-openai.yml` — GitHub Actions entry point.
- `scripts/openai_agent.py` — Python tool-calling controller.
- `scripts/triage.sh.example` — contract/template for firmware extraction.
- `requirements-agent.txt` — OpenAI and MCP client packages.
- `Dockerfile.additions` — additions for the existing analyzer image.

## Important: not yet end-to-end runnable

The repository started empty. The existing project Dockerfile, ESP32 extraction scripts, Ghidra installation and processor-language setup were not present to inspect. The triage script is deliberately a template and exits until real extraction logic is added. The workflow expects a root Dockerfile and an executable `scripts/triage.sh` that creates `output/app.elf`.

Do not interpret a raw ESP32 `.bin` image as an ELF. The extraction stage must identify the chip/image format, parse partitions, recover the application image and create/import a valid ELF with correct architecture and load information. This is the main project-specific integration still outstanding.

## Setup

1. Keep this branch as a review branch; `main` is unchanged.
2. Integrate the existing analyzer Dockerfile and tested triage/extraction commands.
3. Add `Dockerfile.additions` after the `/opt/venv` environment is created. The base image must provide Ubuntu 24.04, Java 21, Ghidra, the correct ESP32 Xtensa/RISC-V language support, pyghidra and pyghidra-mcp.
4. Copy `scripts/triage.sh.example` to `scripts/triage.sh` and replace its TODO/template with the validated extraction pipeline.
5. In GitHub repository Settings → Secrets and variables → Actions, add secret `OPENAI_API_KEY`. Never commit the key.
6. Optionally set Actions variables `OPENAI_MODEL` and `OPENAI_REASONING_EFFORT`. Defaults in this prototype are `gpt-6.3-astra` and `max`; verify model availability for your API project first.
7. Add a firmware file under `input/` only after deciding whether it is appropriate to store in a public repository.

## Agent behavior and limits

The controller discovers MCP tools at runtime but exposes only an allowlist of Ghidra analysis/annotation tools. It has no arbitrary shell, filesystem, network or project-deletion tool. Local functions write evidence notes and the final Markdown report. Budgets are configurable with `MAX_TOOL_CALLS`, `MAX_TURNS`, `MAX_RUNTIME_SECONDS` and `MAX_TOOL_OUTPUT_CHARS`.

The workflow uploads reports, extracted files, logs and the Ghidra project as a 30-day Actions artifact. The current controller records a Responses API response ID and ELF hash, but this prototype does **not** yet restore a matching Ghidra project and resume a prior analysis across separate GitHub runs.

API usage is billed separately from a ChatGPT subscription. Check API model access, data controls and retention settings for your OpenAI organization before sending firmware or decompiled code.

## Security note

This repository is public by choice. Anyone may be able to read committed firmware, extracted content, reports and workflow configuration. Never commit API keys, credentials, private device data or firmware you are not authorized to disclose. Consider using a private repository if the firmware or reports are confidential.
