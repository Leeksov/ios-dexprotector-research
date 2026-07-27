#!/usr/bin/env python3
"""Emulate the REAL decode_string_stage1 (0x1104CC) on each record instead of
reimplementing its 32-round transform (the extractor's transform() is a ~20-line
approximation of a 74-BB / cyclomatic-57 function, hence garbage). Two modes:
(A) decoder in isolation; (B) run the 8 constructors first (shared memory) then
decode, in case the decoder consumes runtime-initialized state.

Usage: dp_decode_emulate.py <binary> <out.json>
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
                                 UC_ARM64_REG_PC, UC_ARM64_REG_X0,
                                 UC_ARM64_REG_X1, UC_ARM64_REG_X2)

DECODER = 0x1104CC
INIT_FUNCS = [0x28A30, 0x21E14, 0x2ADBC, 0x31548, 0x31674, 0x50834, 0x50E3C, 0x520C8]
STACK_BASE, STACK_SIZE = 0x10000000, 0x200000
HEAP_BASE = 0x20000000
RET = 0x0E000000
OUT_BUF = 0x30000000
TEST = [(0xB498A9, 15), (0xB49CEF, 45), (0xB48C64, 21), (0xB49A81, 24),
        (0xB4A143, 26), (0xB49EDB, 8), (0xB49EEB, 14), (0xB49250, 17),
        (0xB4919D, 5), (0xB48D8B, 65)]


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


def disp(data):
    return "".join(chr(v) if 0x20 <= v < 0x7F else {0: "\\0", 9: "\\t", 10: "\\n", 13: "\\r"}.get(v, "\\x%02x" % v) for v in data)


def make_uc(image, segs, hp):
    direct, indirect = CALLS
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    map_image(uc, image, segs)
    uc.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)
    uc.mem_map(HEAP_BASE, 0x4000000, UC_PROT_ALL)
    uc.mem_map(RET, 0x1000, UC_PROT_ALL)
    uc.mem_map(OUT_BUF, 0x10000, UC_PROT_ALL)

    def on_code(emu, addr, size, _):
        if addr == DECODER:
            return
        if addr in direct or addr in indirect:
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
    return uc


def decode_one(uc, rec, out, ln):
    uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x2000)
    uc.reg_write(UC_ARM64_REG_LR, RET)
    uc.mem_write(out, b"\0" * (ln + 32))
    uc.reg_write(UC_ARM64_REG_X0, rec)
    uc.reg_write(UC_ARM64_REG_X1, out)
    uc.reg_write(UC_ARM64_REG_X2, ln)
    try:
        uc.emu_start(DECODER, RET, count=3_000_000)
    except Exception as exc:
        return "<err:%s>" % exc
    return disp(bytes(uc.mem_read(out, ln)))


def run_inits(uc):
    direct, indirect = CALLS
    for fn in INIT_FUNCS:
        uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
        uc.reg_write(UC_ARM64_REG_LR, RET)
        try:
            uc.emu_start(fn, RET, count=3_000_000)
        except Exception:
            pass


def main():
    image = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    segs = parse_segments(image)
    global CALLS
    CALLS = call_sites(image, segs)

    res = {"isolated": {}, "after_constructors": {}}
    # A: decoder in isolation
    hp = [HEAP_BASE + 0x1000]
    uc = make_uc(image, segs, hp)
    for ea, ln in TEST:
        res["isolated"]["0x%X" % ea] = decode_one(uc, ea, OUT_BUF, ln)
    # B: run constructors first, then decode (shared memory)
    hp = [HEAP_BASE + 0x1000]
    uc2 = make_uc(image, segs, hp)
    run_inits(uc2)
    for ea, ln in TEST:
        res["after_constructors"]["0x%X" % ea] = decode_one(uc2, ea, OUT_BUF, ln)

    out.write_text(json.dumps(res, indent=2), encoding="utf-8")
    for mode in res:
        print("== %s ==" % mode)
        for k, v in res[mode].items():
            print("   %s -> %r" % (k, v))
    print("WROTE", out)


if __name__ == "__main__":
    main()
