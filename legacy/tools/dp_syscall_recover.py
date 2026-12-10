#!/usr/bin/env python3
"""Offline recovery of the runtime-decoded direct syscalls.

Every SVC in ios_runtime loads its syscall number into X16 from the flattened
state context (no static MOV #imm), so the numbers cannot be read statically.
This reuses the proven static_string_extractor Unicorn harness (map the image,
stub every BL/BLR, lazily map pages, drive the CFF with return policies) but
replaces the interrupt hook with a logger that captures X16 and X0-X8 at each
SVC, plus a hexdump of the pointer args (sysctl MIB, csops useraddr). No iOS
process is started; this is pure offline emulation of the Mach-O.

Usage: dp_syscall_recover.py <binary> <out.json>
"""

from __future__ import annotations

import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from capstone.arm64 import ARM64_INS_BL, ARM64_INS_BLR, ARM64_OP_IMM
from unicorn import (
    Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL,
    UC_HOOK_CODE, UC_HOOK_INTR, UC_HOOK_MEM_UNMAPPED,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC,
    UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
    UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
    UC_ARM64_REG_X8, UC_ARM64_REG_X16,
)

STACK_BASE = 0x10000000
STACK_SIZE = 0x200000
HEAP_BASE = 0x20000000
HEAP_SIZE = 0x1000000
RETURN_SENTINEL = 0x0E000000

TARGETS = [0x7146C, 0x87974, 0x8AE18, 0xE5C58, 0xECBA8,
           0x85D4C, 0x86C90, 0xE7A0C, 0xEC690, 0x11AA88]

# XNU BSD syscall numbers relevant to RASP / anti-tamper.
SYSNO = {
    1: "exit", 2: "fork", 5: "open", 6: "close", 20: "getpid",
    23: "setuid", 24: "getuid", 25: "geteuid", 26: "ptrace", 33: "access",
    39: "getppid", 46: "sigaction", 48: "sigprocmask", 73: "munmap",
    75: "madvise", 92: "fcntl", 116: "gettimeofday", 169: "csops",
    170: "csops_audittoken", 188: "stat", 189: "fstat", 190: "lstat",
    194: "getrlimit", 197: "mmap", 199: "lseek", 202: "sysctl",
    216: "open_nocancel", 220: "getattrlist", 274: "sysctlbyname",
    286: "pthread_sigmask", 336: "proc_info", 338: "stat64", 339: "fstat64",
    340: "lstat64", 344: "getdirentries64", 357: "getaudit_addr",
    366: "bsdthread_create", 372: "thread_selfid", 381: "csrctl",
    396: "read_nocancel", 397: "write_nocancel", 398: "open_nocancel",
}

ARG_REGS = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3,
            UC_ARM64_REG_X4, UC_ARM64_REG_X5, UC_ARM64_REG_X6, UC_ARM64_REG_X7,
            UC_ARM64_REG_X8]


def parse_segments(image):
    if image[:4] != b"\xcf\xfa\xed\xfe":
        raise ValueError("expected little-endian 64-bit Mach-O")
    ncmds = struct.unpack_from("<I", image, 16)[0]
    off = 32
    segs = {}
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack_from("<II", image, off)
        if cmd == 0x19:
            v = struct.unpack_from("<II16sQQQQiiII", image, off)
            name = v[2].split(b"\0", 1)[0].decode("ascii", "replace")
            segs[name] = {"vmaddr": v[3], "vmsize": v[4],
                          "fileoff": v[5], "filesize": v[6]}
        off += cmdsize
    return segs


def map_image(uc, image, segs):
    end = max(s["vmaddr"] + s["vmsize"] for s in segs.values())
    uc.mem_map(0, (end + 0xFFF) & ~0xFFF, UC_PROT_ALL)
    for s in segs.values():
        if s["filesize"]:
            uc.mem_write(s["vmaddr"], image[s["fileoff"]:s["fileoff"] + s["filesize"]])


def call_sites(image, segs):
    text = segs["__TEXT"]
    start_va = text["vmaddr"] + 0x4000
    start_f = text["fileoff"] + 0x4000
    end_f = text["fileoff"] + text["filesize"]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    md.detail = True
    direct, indirect = {}, set()
    for insn in md.disasm(image[start_f:end_f], start_va):
        if insn.id == ARM64_INS_BL and insn.operands and insn.operands[0].type == ARM64_OP_IMM:
            direct[insn.address] = insn.operands[0].imm
        elif insn.id == ARM64_INS_BLR:
            indirect.add(insn.address)
    return direct, indirect


def recover(image, segs, func, policy, sink):
    direct, indirect = CALLS
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    map_image(uc, image, segs)
    for base, size in ((STACK_BASE, STACK_SIZE), (HEAP_BASE, HEAP_SIZE),
                       (RETURN_SENTINEL, 0x1000)):
        uc.mem_map(base, size, UC_PROT_ALL)
    uc.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x1000)
    uc.reg_write(UC_ARM64_REG_LR, RETURN_SENTINEL)
    for r in ARG_REGS:
        uc.reg_write(r, 0x20010000)

    def on_code(emu, addr, size, _):
        if addr in direct or addr in indirect:
            emu.reg_write(UC_ARM64_REG_X0, policy)
            emu.reg_write(UC_ARM64_REG_PC, addr + 4)

    def on_intr(emu, intno, _):
        pc = emu.reg_read(UC_ARM64_REG_PC)
        x16 = emu.reg_read(UC_ARM64_REG_X16)
        args = [emu.reg_read(r) for r in ARG_REGS[:6]]
        rec = sink[pc]
        rec["x16"].add(x16 & 0xFFFFFFFF)
        rec["args"] = ["0x%X" % a for a in args]
        # hexdump pointer args (MIB for sysctl, useraddr for csops)
        for i in (0, 2, 3):
            a = args[i]
            if 0x10000 <= a < 0x40000000:
                try:
                    rec["mem_x%d" % i] = emu.mem_read(a, 32).hex()
                except Exception:
                    pass
        emu.reg_write(UC_ARM64_REG_X0, 0)  # pretend success

    def on_unmapped(emu, _a, addr, _s, _v, _d):
        page = addr & ~0xFFF
        if 0x10000 <= page < 0x80000000:
            try:
                emu.mem_map(page, 0x1000, UC_PROT_ALL)
                return True
            except Exception:
                return False
        return False

    uc.hook_add(UC_HOOK_CODE, on_code)
    uc.hook_add(UC_HOOK_INTR, on_intr)
    uc.hook_add(UC_HOOK_MEM_UNMAPPED, on_unmapped)
    try:
        uc.emu_start(func, RETURN_SENTINEL, count=2_000_000)
    except Exception as exc:
        sink["_err"].setdefault(func, str(exc))


def main():
    image = Path(sys.argv[1]).read_bytes()
    out = Path(sys.argv[2])
    segs = parse_segments(image)
    global CALLS
    CALLS = call_sites(image, segs)

    results = {}
    for func in TARGETS:
        sink = defaultdict(lambda: {"x16": set()})
        sink["_err"] = {}
        for policy in (0, 1, 0x20010000):
            recover(image, segs, func, policy, sink)
        svcs = {}
        for pc, rec in sink.items():
            if isinstance(pc, int):
                nums = sorted(rec["x16"])
                svcs["0x%X" % pc] = {
                    "syscall_nums": nums,
                    "syscalls": [SYSNO.get(n, "#%d" % n) for n in nums],
                    "args": rec.get("args"),
                    **{k: rec[k] for k in rec if k.startswith("mem_")},
                }
        results["0x%X" % func] = {
            "svc_sites": len(svcs),
            "syscalls_seen": sorted({s for v in svcs.values() for s in v["syscalls"]}),
            "sites": svcs,
            "error": sink["_err"].get(func),
        }
    out.write_text(json.dumps(results, indent=2), encoding="utf-8")
    print(json.dumps({f: {"svc_sites": r["svc_sites"], "syscalls": r["syscalls_seen"], "err": r["error"]}
                      for f, r in results.items()}, indent=2))
    print("WROTE", out)


if __name__ == "__main__":
    main()
