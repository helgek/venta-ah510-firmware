#!/usr/bin/env python3
"""Convert a full ESP32 flash dump's application partition to a minimal ELF32 Xtensa file.

Only app image segments are emitted. NVS, EEPROM and filesystem partitions are
never copied to the output or printed. The ELF preserves segment load addresses
and the image entry point for Ghidra analysis.
"""
import argparse
import hashlib
import json
import struct
from pathlib import Path

PARTITION_MAGIC = b"\xaa\x50"
ELF_MACHINE_XTENSA = 94

def parse_partitions(flash: bytes) -> dict:
    parts = {}
    for pos in range(0x8000, min(len(flash), 0x8000 + 95 * 32), 32):
        entry = flash[pos:pos + 32]
        if len(entry) != 32 or entry == b"\xff" * 32:
            break
        if entry[:2] == b"\xeb\xeb":
            continue
        if entry[:2] != PARTITION_MAGIC:
            break
        part_type, subtype = entry[2], entry[3]
        offset, size = struct.unpack_from("<II", entry, 4)
        label = entry[12:28].split(b"\0", 1)[0].decode("ascii", "replace")
        if offset + size > len(flash):
            raise ValueError(f"Partition {label!r} extends beyond flash image")
        if label in parts:
            raise ValueError(f"Duplicate partition label: {label}")
        parts[label] = {"type": part_type, "subtype": subtype,
                        "offset": offset, "size": size}
    if not parts:
        raise ValueError("No valid ESP32 partition table found at 0x8000")
    return parts

def parse_app_image(image: bytes):
    if len(image) < 24 or image[0] != 0xE9:
        raise ValueError("Application partition does not start with ESP image magic 0xE9")
    count = image[1]
    entrypoint = struct.unpack_from("<I", image, 4)[0]
    pos = 24
    segments = []
    checksum = 0xEF
    for index in range(count):
        if pos + 8 > len(image):
            raise ValueError(f"Truncated segment header #{index}")
        address, size = struct.unpack_from("<II", image, pos)
        pos += 8
        if size == 0 or pos + size > len(image):
            raise ValueError(f"Invalid or truncated segment #{index}")
        payload = image[pos:pos + size]
        for byte in payload:
            checksum ^= byte
        segments.append((address, payload))
        pos += size
    checksum_pos = ((pos + 15) // 16) * 16 - 1
    if checksum_pos >= len(image):
        raise ValueError("Missing ESP image checksum byte")
    if image[checksum_pos] != checksum:
        raise ValueError(
            f"ESP image checksum mismatch: stored 0x{image[checksum_pos]:02x}, "
            f"calculated 0x{checksum:02x}"
        )
    return entrypoint, segments

def classify(address: int):
    # ESP32 Xtensa address windows; order matters because DRAM shares the
    # broader 0x3f.. data-address region.
    if 0x3FF00000 <= address < 0x40000000:
        return "dram", 6  # PF_R | PF_W
    if 0x3F000000 <= address < 0x3F800000:
        return "drom", 4  # PF_R
    if 0x40000000 <= address < 0x40080000:
        return "irom", 5  # PF_R | PF_X
    if 0x40080000 <= address < 0x400C0000:
        return "iram", 5  # PF_R | PF_X
    return "segment", 5

def write_elf(entrypoint: int, segments: list, output: Path):
    # ELF32, little-endian, ET_EXEC, EM_XTENSA. Each original ESP segment
    # becomes one PT_LOAD and one allocatable section at its actual address.
    names = []
    for i, (address, _) in enumerate(segments):
        region, _ = classify(address)
        names.append(f".{region}.{i}")
    shstr = b"\0.shstrtab\0" + b"".join(name.encode() + b"\0" for name in names)
    name_offsets = {}
    cursor_name = len(b"\0.shstrtab\0")
    for name in names:
        name_offsets[name] = cursor_name
        cursor_name += len(name) + 1

    ehsize, phentsize = 52, 32
    phoff = ehsize
    cursor = (ehsize + phentsize * len(segments) + 15) & ~15
    payload_records, phdrs, section_headers = [], [], []

    for i, (address, payload) in enumerate(segments):
        region, p_flags = classify(address)
        cursor = (cursor + 3) & ~3
        file_offset = cursor
        payload_records.append((file_offset, payload))
        phdrs.append(struct.pack(
            "<IIIIIIII", 1, file_offset, address, address,
            len(payload), len(payload), p_flags, 4
        ))
        sh_flags = 2 | (1 if p_flags & 2 else 0) | (4 if p_flags & 1 else 0)
        section_headers.append((
            name_offsets[names[i]], 1, sh_flags, address, file_offset,
            len(payload), 0, 0, 4, 0
        ))
        cursor += len(payload)

    shstr_offset = cursor
    cursor += len(shstr)
    section_headers.append((1, 3, 0, 0, shstr_offset, len(shstr), 0, 0, 1, 0))
    shoff = (cursor + 3) & ~3
    all_sections = [(0, 0, 0, 0, 0, 0, 0, 0, 0, 0)] + section_headers
    ident = b"\x7fELF" + bytes((1, 1, 1, 0, 0)) + b"\0" * 7
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH", ident, 2, ELF_MACHINE_XTENSA, 1,
        entrypoint, phoff, shoff, 0, ehsize, phentsize, len(phdrs),
        40, len(all_sections), len(all_sections) - 1
    )
    with output.open("wb") as stream:
        stream.write(ehdr)
        for header in phdrs:
            stream.write(header)
        for file_offset, payload in payload_records:
            if stream.tell() < file_offset:
                stream.write(b"\0" * (file_offset - stream.tell()))
            stream.write(payload)
        if stream.tell() < shstr_offset:
            stream.write(b"\0" * (shstr_offset - stream.tell()))
        stream.write(shstr)
        if stream.tell() < shoff:
            stream.write(b"\0" * (shoff - stream.tell()))
        for section in all_sections:
            stream.write(struct.pack("<IIIIIIIIII", *section))

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("flash_dump")
    parser.add_argument("--partition", default="app0")
    parser.add_argument("--elf", required=True)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()

    flash_path = Path(args.flash_dump)
    flash = flash_path.read_bytes()
    partitions = parse_partitions(flash)
    if args.partition not in partitions:
        raise SystemExit(f"Application partition {args.partition!r} not found")
    part = partitions[args.partition]
    if part["type"] != 0:
        raise SystemExit(f"Partition {args.partition!r} is not an application partition")

    app = flash[part["offset"]:part["offset"] + part["size"]]
    entrypoint, segments = parse_app_image(app)
    elf_path = Path(args.elf)
    manifest_path = Path(args.manifest)
    elf_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    write_elf(entrypoint, segments, elf_path)

    manifest = {
        "input_file": flash_path.name,
        "flash_size_bytes": len(flash),
        "flash_sha256": hashlib.sha256(flash).hexdigest(),
        "partition": args.partition,
        "partition_offset": hex(part["offset"]),
        "partition_size_bytes": part["size"],
        "entrypoint": hex(entrypoint),
        "architecture": "Xtensa ESP32 (ELF32 little-endian)",
        "segments": [
            {"address": hex(address), "size_bytes": len(payload),
             "region": classify(address)[0]}
            for address, payload in segments
        ],
        "elf_sha256": hashlib.sha256(elf_path.read_bytes()).hexdigest(),
        "nvs_or_user_data_exported": False
    }
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))

if __name__ == "__main__":
    main()
