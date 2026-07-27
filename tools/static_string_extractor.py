#!/usr/bin/env python3
"""Statically extract every direct ios_runtime stage-1 decoder record.

The script does not execute the protected application.  It identifies direct
calls to 0x1104CC, recovers the record pointer passed in X0, reproduces the
32-round transform, and writes a machine-readable catalogue plus raw outputs.

Many call sites are CFF decoys and intentionally decode to binary garbage.
Those outputs are retained verbatim and classified instead of being discarded.
"""

from __future__ import annotations

import argparse
import csv
import json
import struct
from collections import defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import (
    ARM64_INS_ADD,
    ARM64_INS_ADR,
    ARM64_INS_ADRP,
    ARM64_INS_BL,
    ARM64_INS_MOV,
    ARM64_OP_IMM,
    ARM64_OP_REG,
    ARM64_REG_X0,
)

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn import UC_HOOK_MEM_UNMAPPED, UC_MODE_ARM, UC_PROT_ALL
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X6,
    UC_ARM64_REG_X7,
    UC_ARM64_REG_X8,
)


DECODER_EA = 0x1104CC
KEY_EA = 0xB4A971
RETURN_SENTINEL = 0x0E000000
STACK_BASE = 0x10000000
STACK_SIZE = 0x200000
HEAP_BASE = 0x20000000
HEAP_SIZE = 0x1000000

DECODER_CALLERS = [
    0x84C0, 0x9E4C, 0xCDCC, 0x18A10, 0x198DC, 0x1A060, 0x1B2E4,
    0x1D79C, 0x21E14, 0x221E4, 0x22628, 0x28F44, 0x29910, 0x2A274,
    0x2A44C, 0x2A61C, 0x2A728, 0x2ADBC, 0x3CF24, 0x45A08, 0x488B8,
    0x4A294, 0x51658, 0x520C8, 0x52E0C, 0x62DCC, 0x63CB8, 0x64EDC,
    0x6565C, 0x67600, 0x69E54, 0x6AEC8, 0x7146C, 0x7CB70, 0x7DA40,
    0x8437C, 0x8632C, 0x86C90, 0x87974, 0x8AE18, 0x8CC30, 0xE4640,
    0xE5C58, 0xE8324, 0xE8B40, 0xE9460, 0xEA670, 0xEA93C, 0xEB8EC,
    0xECBA8, 0xEE970, 0xEF1B0, 0xEFBB0, 0x113118, 0x113B3C,
    0x1206FC, 0x121914,
]

# These three call sites select between two records.  A single-value ADRP/ADD
# backtracker cannot represent the conditional X0, so preserve both statically
# proven alternatives in the output catalog.
DYNAMIC_CALL_ALTERNATIVES = {
    0x1DF58: (0xB4867F, 0xB48818),
    0x1E1E4: (0xB486B8, 0xB48851),
    0x1EA90: (0xB487C1, 0xB4895A),
}

# Exact lengths observed while statically emulating constructor/CFF entry paths.
LENGTH_OVERRIDES = {
    0xB48C64: 21,
    0xB48C81: 35,
    0xB48CAC: 42,
    0xB48CDE: 13,
    0xB48CF3: 12,
    0xB48D07: 10,
    0xB48D19: 11,
    0xB48D2C: 17,
    0xB48D45: 13,
    0xB48D5A: 6,
    0xB48D68: 27,
    0xB48D8B: 65,
    0xB48DD4: 36,
    0xB4919D: 5,
    0xB49250: 17,
    0xB498A9: 15,
    0xB49A81: 24,
    0xB49AA1: 28,
    0xB49AC5: 30,
    0xB49AEB: 22,
    0xB49B09: 32,
    0xB49B31: 25,
    0xB49B52: 26,
    0xB49B74: 30,
    0xB49B9A: 30,
    0xB49BC0: 27,
    0xB49BE3: 50,
    0xB49C1D: 61,
    0xB49C62: 16,
    0xB49C7A: 47,
    0xB4AD85: 9,
    0xB4AD96: 10,
    0xB4ADA8: 9,
    0xB4ADB9: 4,
    0xB4ADC5: 9,
    0xB4ADD6: 14,
    0xB4ADEC: 15,
    0xB4AE03: 5,
    0xB4AE10: 8,
    0xB4AE20: 10,
    0xB4AE32: 4,
    0xB4AE3E: 10,
    0xB4AE50: 5,
    0xB4AE5D: 8,
    0xB4AE6D: 10,
    0xB4AE7F: 5,
}


def parse_segments(image: bytes) -> dict[str, dict[str, int]]:
    if image[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("expected a little-endian 64-bit Mach-O")
    ncmds = struct.unpack_from("<I", image, 16)[0]
    command_offset = 32
    result: dict[str, dict[str, int]] = {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", image, command_offset)
        if cmd == 0x19:
            values = struct.unpack_from(
                "<II16sQQQQiiII", image, command_offset
            )
            segname = values[2].split(b"\0", 1)[0].decode("ascii", "replace")
            vmaddr, vmsize, fileoff, filesize = values[3:7]
            result[segname] = {
                "vmaddr": vmaddr,
                "vmsize": vmsize,
                "fileoff": fileoff,
                "filesize": filesize,
            }
        command_offset += cmdsize
    return result


def va_to_file(segment: dict[str, int], va: int) -> int:
    return segment["fileoff"] + va - segment["vmaddr"]


def disassemble_text(image: bytes, text: dict[str, int]):
    # The first 0x4000 bytes contain the Mach-O header/load commands.
    start_va = text["vmaddr"] + 0x4000
    start_file = text["fileoff"] + 0x4000
    end_file = text["fileoff"] + text["filesize"]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    return list(md.disasm(image[start_file:end_file], start_va))


def recover_direct_calls(instructions) -> list[tuple[int, int | None]]:
    results = []
    for call_index, insn in enumerate(instructions):
        if (
            insn.id != ARM64_INS_BL
            or not insn.operands
            or insn.operands[0].type != ARM64_OP_IMM
            or insn.operands[0].imm != DECODER_EA
        ):
            continue

        registers: dict[int, int] = {}
        for current in instructions[max(0, call_index - 120) : call_index]:
            operands = current.operands
            if not operands:
                continue
            destination = (
                operands[0].reg if operands[0].type == ARM64_OP_REG else None
            )
            value = None
            if (
                current.id in (ARM64_INS_ADRP, ARM64_INS_ADR)
                and len(operands) >= 2
                and operands[1].type == ARM64_OP_IMM
            ):
                value = operands[1].imm
            elif (
                current.id == ARM64_INS_ADD
                and len(operands) >= 3
                and operands[1].type == ARM64_OP_REG
                and operands[2].type == ARM64_OP_IMM
                and operands[1].reg in registers
            ):
                value = registers[operands[1].reg] + operands[2].imm
            elif (
                current.id == ARM64_INS_MOV
                and len(operands) >= 2
                and operands[1].type == ARM64_OP_REG
                and operands[1].reg in registers
            ):
                value = registers[operands[1].reg]

            if destination is not None:
                if value is None:
                    registers.pop(destination, None)
                else:
                    registers[destination] = value

        results.append((insn.address, registers.get(ARM64_REG_X0)))
    return results


def map_image(uc: Uc, image: bytes, segments: dict[str, dict[str, int]]) -> None:
    image_end = max(
        segment["vmaddr"] + segment["vmsize"] for segment in segments.values()
    )
    uc.mem_map(0, (image_end + 0xFFF) & ~0xFFF, UC_PROT_ALL)
    for segment in segments.values():
        if not segment["filesize"]:
            continue
        start = segment["fileoff"]
        end = start + segment["filesize"]
        uc.mem_write(segment["vmaddr"], image[start:end])


def explore_exact_lengths(
    image: bytes,
    segments: dict[str, dict[str, int]],
    instructions,
) -> dict[int, set[tuple[int, int]]]:
    """Execute each caller locally while replacing every nested call.

    Three return policies cover the common zero/non-zero CFF branches.  This
    remains static/offline: no iOS process or protected code outside Unicorn is
    started.
    """
    direct_targets = {}
    indirect_calls = set()
    from capstone.arm64 import ARM64_INS_BLR

    for instruction in instructions:
        if (
            instruction.id == ARM64_INS_BL
            and instruction.operands
            and instruction.operands[0].type == ARM64_OP_IMM
        ):
            direct_targets[instruction.address] = instruction.operands[0].imm
        elif instruction.id == ARM64_INS_BLR:
            indirect_calls.add(instruction.address)

    discoveries: dict[int, set[tuple[int, int]]] = defaultdict(set)
    argument_registers = (
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
        UC_ARM64_REG_X3,
        UC_ARM64_REG_X4,
        UC_ARM64_REG_X5,
        UC_ARM64_REG_X6,
        UC_ARM64_REG_X7,
        UC_ARM64_REG_X8,
    )
    for policy in (0, 1, 0x20010000):
        for caller in DECODER_CALLERS:
            uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
            map_image(uc, image, segments)
            uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
            uc.mem_map(HEAP_BASE, HEAP_SIZE, UC_PROT_ALL)
            uc.mem_map(RETURN_SENTINEL, 0x1000, UC_PROT_ALL)
            uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
            uc.reg_write(UC_ARM64_REG_LR, RETURN_SENTINEL)
            for register in argument_registers:
                uc.reg_write(register, 0x20010000)

            def on_code(emulator, address, _size, _data):
                if address in direct_targets:
                    target = direct_targets[address]
                    if target == DECODER_EA:
                        record_ea = emulator.reg_read(UC_ARM64_REG_X0)
                        length = emulator.reg_read(UC_ARM64_REG_X2)
                        discoveries[address].add((record_ea, length))
                        emulator.reg_write(
                            UC_ARM64_REG_X0,
                            emulator.reg_read(UC_ARM64_REG_X1),
                        )
                    else:
                        emulator.reg_write(UC_ARM64_REG_X0, policy)
                    emulator.reg_write(UC_ARM64_REG_PC, address + 4)
                elif address in indirect_calls:
                    emulator.reg_write(UC_ARM64_REG_X0, policy)
                    emulator.reg_write(UC_ARM64_REG_PC, address + 4)

            def on_interrupt(emulator, _interrupt, _data):
                emulator.reg_write(UC_ARM64_REG_X0, policy)

            def on_unmapped(emulator, _access, address, _size, _value, _data):
                page = address & ~0xFFF
                if 0x10000 <= page < 0x80000000:
                    try:
                        emulator.mem_map(page, 0x1000, UC_PROT_ALL)
                        return True
                    except Exception:
                        return False
                return False

            uc.hook_add(UC_HOOK_CODE, on_code)
            uc.hook_add(UC_HOOK_INTR, on_interrupt)
            uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
            try:
                uc.emu_start(caller, RETURN_SENTINEL, count=300_000)
            except Exception:
                pass
    return discoveries


def transform(record: bytes, key: bytes, length: int) -> bytes:
    if len(record) < 8 + length:
        raise ValueError("record is truncated")
    state_a, state_b = struct.unpack_from("<II", record, 0)
    key_words = struct.unpack("<8I", key)
    stream = bytearray()
    while len(stream) < length:
        for counter in range(0, 64, 2):
            state_b = (
                state_b
                + counter
                + state_a
                + (((state_a << 6) & 0xFFFFFFFF) ^ (state_a >> 8))
                + key_words[counter & 6]
            ) & 0xFFFFFFFF
            state_a = (
                state_a
                + (counter | 1)
                + state_b
                + (((state_b << 6) & 0xFFFFFFFF) ^ (state_b >> 8))
                + key_words[(counter | 1) & 7]
            ) & 0xFFFFFFFF
        stream += struct.pack("<II", state_a, state_b)
    return bytes(
        ciphertext ^ keystream
        for ciphertext, keystream in zip(record[8 : 8 + length], stream)
    )


def display_bytes(data: bytes) -> str:
    return "".join(
        chr(value)
        if 0x20 <= value < 0x7F
        else {
            0: r"\0",
            9: r"\t",
            10: r"\n",
            13: r"\r",
        }.get(value, rf"\x{value:02x}")
        for value in data
    )


def classify(data: bytes) -> tuple[str, float]:
    if not data:
        return "empty", 1.0
    printable = sum(
        value in (9, 10, 13) or 0x20 <= value < 0x7F for value in data
    )
    ratio = printable / len(data)
    if data.endswith(b"\0") and ratio >= 0.90:
        return "candidate_c_string", ratio
    if ratio >= 0.90:
        return "candidate_text", ratio
    return "binary_or_decoy", ratio


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument(
        "--fallback-length",
        type=int,
        default=256,
        help="bytes emitted when a precise/inferred boundary is unavailable",
    )
    parser.add_argument(
        "--skip-length-exploration",
        action="store_true",
        help="do not emulate caller blocks to recover exact X2 lengths",
    )
    args = parser.parse_args()

    image = args.binary.read_bytes()
    segments = parse_segments(image)
    text = segments["__TEXT"]
    data0 = segments["__DATA0"]
    instructions = disassemble_text(image, text)
    calls = recover_direct_calls(instructions)
    explored = (
        {}
        if args.skip_length_exploration
        else explore_exact_lengths(image, segments, instructions)
    )

    calls_by_record: dict[int, list[int]] = defaultdict(list)
    unresolved_calls = []
    data0_end = data0["vmaddr"] + data0["filesize"]
    for call_ea, record_ea in calls:
        if record_ea is None or not data0["vmaddr"] <= record_ea < data0_end:
            unresolved_calls.append(call_ea)
        else:
            calls_by_record[record_ea].append(call_ea)

    records = sorted(calls_by_record)
    next_record = {
        current: following for current, following in zip(records, records[1:])
    }
    key_offset = va_to_file(data0, KEY_EA)
    key = image[key_offset : key_offset + 32]
    explored_lengths_by_record: dict[int, set[int]] = defaultdict(set)
    for observations in explored.values():
        for record_ea, length in observations:
            if (
                data0["vmaddr"] <= record_ea < data0_end
                and 0 < length <= data0["filesize"]
            ):
                explored_lengths_by_record[record_ea].add(length)

    args.output_dir.mkdir(parents=True, exist_ok=True)
    raw_dir = args.output_dir / "decoded_records"
    raw_dir.mkdir(parents=True, exist_ok=True)
    # Prevent obsolete files from earlier/inferred lengths from looking like
    # current catalog entries after a more accurate extraction pass.
    for stale_path in raw_dir.glob("*.bin"):
        stale_path.unlink()

    rows = []
    for record_ea in records:
        explored_lengths = explored_lengths_by_record.get(record_ea, set())
        if len(explored_lengths) == 1:
            length = next(iter(explored_lengths))
            length_source = "caller_emulation"
        elif record_ea in LENGTH_OVERRIDES:
            length = LENGTH_OVERRIDES[record_ea]
            length_source = "verified_override"
        elif record_ea in next_record:
            length = next_record[record_ea] - record_ea - 8
            length_source = "next_direct_record"
        else:
            length = args.fallback_length
            length_source = "fallback"

        maximum = data0_end - record_ea - 8
        length = max(0, min(length, maximum))
        file_offset = va_to_file(data0, record_ea)
        record = image[file_offset : file_offset + 8 + length]
        decoded = transform(record, key, length)
        category, printable_ratio = classify(decoded)
        raw_path = raw_dir / f"{record_ea:08X}_{length}.bin"
        raw_path.write_bytes(decoded)
        rows.append(
            {
                "record_ea": f"0x{record_ea:X}",
                "calls": [f"0x{ea:X}" for ea in calls_by_record[record_ea]],
                "length": length,
                "length_source": length_source,
                "classification": category,
                "printable_ratio": round(printable_ratio, 6),
                "nul_offsets": [
                    index for index, value in enumerate(decoded) if value == 0
                ],
                "decoded_hex": decoded.hex(),
                "decoded_display": display_bytes(decoded),
                "raw_file": str(raw_path),
            }
        )

    json_path = args.output_dir / "decoded_records.json"
    json_path.write_text(
        json.dumps(
            {
                "binary": str(args.binary),
                "decoder_ea": f"0x{DECODER_EA:X}",
                "key_ea": f"0x{KEY_EA:X}",
                "key_hex": key.hex(),
                "call_count": len(calls),
                "direct_call_count": sum(len(value) for value in calls_by_record.values()),
                "unique_record_count": len(records),
                "unresolved_calls": [f"0x{ea:X}" for ea in unresolved_calls],
                "conditional_call_alternatives": {
                    f"0x{call_ea:X}": [
                        f"0x{record_ea:X}" for record_ea in alternatives
                    ]
                    for call_ea, alternatives in DYNAMIC_CALL_ALTERNATIVES.items()
                },
                "explored_call_count": len(explored),
                "exact_length_record_count": sum(
                    len(lengths) == 1
                    for lengths in explored_lengths_by_record.values()
                ),
                "conflicting_explored_lengths": {
                    f"0x{record_ea:X}": sorted(lengths)
                    for record_ea, lengths in explored_lengths_by_record.items()
                    if len(lengths) > 1
                },
                "records": rows,
            },
            indent=2,
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )

    csv_path = args.output_dir / "decoded_records.csv"
    with csv_path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(
            stream,
            fieldnames=[
                "record_ea",
                "calls",
                "length",
                "length_source",
                "classification",
                "printable_ratio",
                "nul_offsets",
                "decoded_hex",
                "decoded_display",
                "raw_file",
            ],
        )
        writer.writeheader()
        for row in rows:
            flat = dict(row)
            flat["calls"] = " ".join(row["calls"])
            flat["nul_offsets"] = " ".join(map(str, row["nul_offsets"]))
            writer.writerow(flat)

    summary = {
        "calls": len(calls),
        "direct_calls": sum(len(value) for value in calls_by_record.values()),
        "unique_records": len(records),
        "unresolved_calls": len(unresolved_calls),
        "explored_calls": len(explored),
        "exact_length_records": sum(
            len(lengths) == 1 for lengths in explored_lengths_by_record.values()
        ),
        "classifications": {
            category: sum(row["classification"] == category for row in rows)
            for category in sorted({row["classification"] for row in rows})
        },
        "json": str(json_path),
        "csv": str(csv_path),
    }
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
