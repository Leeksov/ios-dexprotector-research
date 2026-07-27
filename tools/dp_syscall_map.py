"""Whole-binary direct-syscall (SVC) map: for each SVC site, the function, the
X16 (syscall number) source, and the X0-X8 argument sources, classified as
direct (MOV #imm, statically resolvable) or runtime-decoded (LDR from the
flattened state context). Writes JSON for downstream analysis.
"""

from __future__ import annotations

import json
from pathlib import Path

import ida_bytes
import ida_funcs
import ida_segment
import idc

OUT = Path(
    "/path/to/Documents/dexprotector research/revolut_ios_runtime/"
    "analysis/rasp_workflow/syscall_map.json"
)
OUT.parent.mkdir(parents=True, exist_ok=True)

# XNU BSD (SVC #0x80 / unix) syscall numbers relevant to RASP.
SYSNO = {
    1: "exit", 2: "fork", 5: "open", 20: "getpid", 23: "setuid",
    24: "getuid", 25: "geteuid", 26: "ptrace", 33: "access",
    39: "getppid", 46: "sigaction", 48: "sigprocmask", 73: "munmap",
    75: "madvise", 92: "fcntl", 116: "gettimeofday", 169: "csops",
    170: "csops_audittoken", 188: "stat", 189: "fstat", 190: "lstat",
    194: "getrlimit", 197: "mmap", 199: "lseek", 202: "sysctl",
    216: "open_nocancel", 274: "sysctlbyname", 336: "proc_info",
    338: "stat64", 339: "fstat64", 340: "lstat64", 344: "getdirentries64",
    357: "getaudit_addr", 372: "thread_selfid", 396: "read_nocancel",
    397: "write_nocancel", 398: "open_nocancel", 6: "close",
}


def back(ea, n):
    out = []
    h = idc.prev_head(ea)
    for _ in range(n):
        if h == idc.BADADDR or h < 0:
            break
        out.append(h)
        h = idc.prev_head(h)
    return out


def find_reg_setter(ea, reg):
    """Nearest preceding write of `reg` (e.g. 'X16'); returns (disasm, imm|None)."""
    for h in back(ea, 48):
        d = idc.GetDisasm(h) or ""
        # dest operand is the first token after the mnemonic
        parts = d.replace(",", " ").split()
        if len(parts) >= 2 and parts[1] == reg:
            imm = None
            m = idc.print_insn_mnem(h)
            if m in ("MOV", "MOVZ", "MOVK", "ORR") and "#" in d:
                try:
                    imm = idc.get_operand_value(h, 1)
                except Exception:
                    imm = None
            return {"disasm": d, "mnem": m, "imm": imm}
    return None


svcs = []
for i in range(ida_segment.get_segm_qty()):
    g = ida_segment.getnseg(i)
    if not (g.perm & ida_segment.SEGPERM_EXEC):
        continue
    data = ida_bytes.get_bytes(g.start_ea, g.end_ea - g.start_ea) or b""
    for off in range(0, len(data) - 3, 4):
        if data[off:off + 4] in (b"\x01\x00\x00\xd4", b"\x01\x10\x00\xd4"):
            svcs.append(g.start_ea + off)

rows = []
for ea in sorted(svcs):
    f = ida_funcs.get_func(ea)
    x16 = find_reg_setter(ea, "X16")
    sysno = None
    if x16 and x16.get("imm") is not None:
        sysno = int(x16["imm"]) & 0xFFFFFFFF
    args = {}
    for reg in ("X0", "X1", "X2", "X3", "X4", "X5"):
        s = find_reg_setter(ea, reg)
        if s:
            args[reg] = s["disasm"]
    rows.append({
        "svc": "0x%X" % ea,
        "func": "0x%X" % int(f.start_ea) if f else None,
        "func_name": ida_funcs.get_func_name(ea) if f else None,
        "x16": x16,
        "sysno": sysno,
        "syscall": SYSNO.get(sysno) if sysno is not None else None,
        "x16_runtime_decoded": bool(x16 and x16.get("imm") is None),
        "args": args,
    })

by_func = {}
for r in rows:
    by_func.setdefault(r["func"], []).append(r)

summary = {
    "total_svcs": len(rows),
    "functions": {
        f: {
            "count": len(rs),
            "syscalls": sorted({r["syscall"] or ("#%s" % r["sysno"] if r["sysno"] is not None else "runtime") for r in rs}),
            "all_runtime_decoded": all(r["x16_runtime_decoded"] for r in rs),
        }
        for f, rs in sorted(by_func.items(), key=lambda kv: kv[0] or "")
    },
}
OUT.write_text(json.dumps({"summary": summary, "sites": rows}, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
print("WROTE", OUT)
