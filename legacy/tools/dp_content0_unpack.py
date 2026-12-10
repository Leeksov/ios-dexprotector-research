#!/usr/bin/env python3
"""Test whether a load-time constructor pre-transforms __content0 / the string
key in place, which would explain why static stage-1 decode yields only garbage.

Emulates the 8 __mod_init_func constructors (and the bootstrap) in one Unicorn
instance sharing memory, snapshots __content0 before/after, reports the changed
byte ranges, and re-runs the stage-1 transform on a few known records using the
POST-constructor bytes. Pure offline emulation of the Mach-O; no device.

Usage: dp_content0_unpack.py <binary> <out.json>
"""
from __future__ import annotations

import json
import struct
import sys
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_INS_BL, ARM64_INS_BLR, ARM64_OP_IMM
from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL,
                     UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_UNMAPPED)
from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_LR,
                                 UC_ARM64_REG_PC, UC_ARM64_REG_X0)

CONTENT0 = (0xB40000, 0xC98000)
KEY_EA = 0xB4A971
INIT_FUNCS = [0x28A30, 0x21E14, 0x2ADBC, 0x31548, 0x31674, 0x50834, 0x50E3C, 0x520C8]
BOOTSTRAP = [0x8008, 0x8190]
STACK_BASE, STACK_SIZE = 0x10000000, 0x200000
HEAP_BASE, HEAP_SIZE = 0x20000000, 0x2000000
RET = 0x0E000000
# (record_ea, length) known from static_string_extractor LENGTH_OVERRIDES / report
TEST_RECORDS = [(0xB498A9, 15), (0xB49CEF, 45), (0xB48C64, 21), (0xB49A81, 24),
                (0xB4A143, 26), (0xB49EDB, 8), (0xB49EEB, 14)]


def parse_segments(image):
    ncmds = struct.unpack_from("<I", image, 16)[0]
    off, segs = 32, {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", image, off)
        if cmd == 0x19:
            v = struct.unpack_from("<II16sQQQQiiII", image, off)
            segs[v[2].split(b"\0", 1)[0].decode("ascii", "replace")] = {
                "vmaddr": v[3], "vmsize": v[4], "fileoff": v[5], "filesize": v[6]}
        off += cmdsize
    return segs


def map_image(uc, image, segs):
    end = max(s["vmaddr"] + s["vmsize"] for s in segs.values())
    uc.mem_map(0, (end + 0xFFF) & ~0xFFF, UC_PROT_ALL)
    for s in segs.values():
        if s["filesize"]:
            uc.mem_write(s["vmaddr"], image[s["fileoff"]:s["fileoff"] + s["filesize"]])


def call_sites(image, segs):
    t = segs["__TEXT"]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM); md.detail = True
    sf = t["fileoff"] + 0x4000
    direct, indirect = {}, set()
    for insn in md.disasm(image[sf:t["fileoff"] + t["filesize"]], t["vmaddr"] + 0x4000):
        if insn.id == ARM64_INS_BL and insn.operands and insn.operands[0].type == ARM64_OP_IMM:
            direct[insn.address] = insn.operands[0].imm
        elif insn.id == ARM64_INS_BLR:
            indirect.add(insn.address)
    return direct, indirect


def transform(record, key, length):
    if len(record) < 8 + length:
        return b""
    a, b = struct.unpack_from("<II", record, 0)
    kw = struct.unpack("<8I", key)
    stream = bytearray()
    while len(stream) < length:
        for c in range(0, 64, 2):
            b = (b + c + a + (((a << 6) & 0xFFFFFFFF) ^ (a >> 8)) + kw[c & 6]) & 0xFFFFFFFF
            a = (a + (c | 1) + b + (((b << 6) & 0xFFFFFFFF) ^ (b >> 8)) + kw[(c | 1) & 7]) & 0xFFFFFFFF
        stream += struct.pack("<II", a, b)
    return bytes(x ^ y for x, y in zip(record[8:8 + length], stream))


def disp(data):
    return "".join(chr(v) if 0x20 <= v < 0x7F else {0: "\\0", 9: "\\t", 10: "\\n", 13: "\\r"}.get(v, "\\x%02x" % v) for v in data)


def run_constructors(image, segs, funcs):
    direct, indirect = CALLS
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    map_image(uc, image, segs)
    for base, size in ((STACK_BASE, STACK_SIZE), (HEAP_BASE, HEAP_SIZE), (RET, 0x1000)):
        uc.mem_map(base, size, UC_PROT_ALL)
    hp = [HEAP_BASE + 0x1000]

    def on_code(emu, addr, size, _):
        if addr in direct or addr in indirect:
            # crude malloc: hand back bumping heap for any call returning a ptr
            emu.reg_write(UC_ARM64_REG_X0, hp[0]); hp[0] += 0x400
            emu.reg_write(UC_ARM64_REG_PC, addr + 4)

    def on_intr(emu, i, _):
        emu.reg_write(UC_ARM64_REG_X0, 0)

    def on_unmapped(emu, a, addr, s, v, d):
        page = addr & ~0xFFF
        if 0x10000 <= page < 0x80000000:
            try:
                emu.mem_map(page, 0x1000, UC_PROT_ALL); return True
            except Exception:
                return False
        return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_INTR, on_intr)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
    for fn in funcs:
        uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
        uc.reg_write(UC_ARM64_REG_LR, RET)
        for r in range(UC_ARM64_REG_X0, UC_ARM64_REG_X0 + 8):
            uc.reg_write(r, 0)
        try:
            uc.emu_start(fn, RET, count=5_000_000)
        except Exception:
            pass
    return uc


def main():
    image = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    segs = parse_segments(image)
    global CALLS
    CALLS = call_sites(image, segs)

    disk = image[parse_off(segs, CONTENT0[0]):parse_off(segs, CONTENT0[0]) + (CONTENT0[1] - CONTENT0[0])]

    result = {}
    for label, funcs in (("initfuncs", INIT_FUNCS), ("bootstrap+init", BOOTSTRAP + INIT_FUNCS)):
        uc = run_constructors(image, segs, funcs)
        after = uc.mem_read(CONTENT0[0], CONTENT0[1] - CONTENT0[0])
        # diff
        changed = []
        run_start = None
        for i in range(len(after)):
            d = (i < len(disk) and after[i] != disk[i])
            if d and run_start is None:
                run_start = i
            elif not d and run_start is not None:
                changed.append((run_start, i)); run_start = None
        total_changed = sum(e - s for s, e in changed)
        key_disk = disk[KEY_EA - CONTENT0[0]:KEY_EA - CONTENT0[0] + 32]
        key_after = bytes(after[KEY_EA - CONTENT0[0]:KEY_EA - CONTENT0[0] + 32])
        recs = {}
        for ea, ln in TEST_RECORDS:
            o = ea - CONTENT0[0]
            rec_after = bytes(after[o:o + 8 + ln])
            recs["0x%X" % ea] = {
                "decoded_after": disp(transform(rec_after, key_after, ln)),
                "decoded_after_diskkey": disp(transform(rec_after, key_disk, ln)),
            }
        result[label] = {
            "content0_bytes_changed": total_changed,
            "changed_ranges_head": [["0x%X" % (CONTENT0[0] + s), "0x%X" % (CONTENT0[0] + e)] for s, e in changed[:20]],
            "key_changed": key_disk != key_after,
            "key_disk": key_disk.hex(),
            "key_after": key_after.hex(),
            "records": recs,
        }
    # baseline: on-disk decode (what the old extractor did)
    base = {}
    key_disk = disk[KEY_EA - CONTENT0[0]:KEY_EA - CONTENT0[0] + 32]
    for ea, ln in TEST_RECORDS:
        o = ea - CONTENT0[0]
        base["0x%X" % ea] = disp(transform(bytes(disk[o:o + 8 + ln]), key_disk, ln))
    result["baseline_ondisk"] = base

    out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    for label in result:
        r = result[label]
        if label == "baseline_ondisk":
            print("== baseline (on-disk, old method) =="); [print("   %s -> %r" % (k, v)) for k, v in r.items()]
            continue
        print("== %s: content0_changed=%d key_changed=%s ==" % (label, r["content0_bytes_changed"], r["key_changed"]))
        for k, v in r["records"].items():
            print("   %s -> %r" % (k, v["decoded_after"]))
    print("WROTE", out)


def parse_off(segs, va):
    for s in segs.values():
        if s["vmaddr"] <= va < s["vmaddr"] + s["filesize"]:
            return s["fileoff"] + va - s["vmaddr"]
    return 0


if __name__ == "__main__":
    main()
