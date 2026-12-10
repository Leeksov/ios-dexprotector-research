#!/usr/bin/env python3
"""Emulate the ios_runtime bootstrap (malloc-interpose lazy init sub_848C4) with unicorn.
Logs: GOT slot writes, dlsym/dlopen names, unresolved GOT calls, syscalls, writes into __contentN."""
import sys, struct, json, collections
from unicorn import *
from unicorn.arm64_const import *

BIN = sys.argv[1]
OUT = sys.argv[2]
ENTRY = int(sys.argv[3], 16) if len(sys.argv) > 3 else 0x848C4
d = open(BIN, "rb").read()

# ---- parse Mach-O segments ----
ncmds = struct.unpack_from("<I", d, 16)[0]; off = 32; segs = []
while ncmds:
    cmd, sz = struct.unpack_from("<II", d, off)
    if cmd == 0x19:
        name = d[off + 8:off + 24].rstrip(b"\0").decode()
        vm, vs, fo, fs = struct.unpack_from("<QQQQ", d, off + 24)
        segs.append((name, vm, vs, fo, fs))
    off += sz; ncmds -= 1

B = 0x100000000
mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
for name, vm, vs, fo, fs in segs:
    if name == "__PAGEZERO" or vs == 0: continue
    mu.mem_map(B + (vm & ~0x3fff), ((vm + vs + 0x3fff) & ~0x3fff) - (vm & ~0x3fff), UC_PROT_ALL)
    mu.mem_write(B + vm, d[fo:fo + min(fs, vs)])
_fx = json.load(open(__import__("os").path.dirname(__file__) + "/fixups.json"))
for a, t in _fx["rebase"]: mu.mem_write(B + a, struct.pack("<Q", B + t))

GOT, GOTN = B + 0x1B4000, 0x7E8 // 8
BOUND = {B + 0x1B43D8: "dlopen", B + 0x1B43E0: "dlsym", B + 0x1B44E0: "malloc", B + 0x1B4508: "mmap", B + 0x1B4530: "pread", B + 0x1B45D0: "read"}
TRAMP = 0x40000000; SYMT = 0x41000000; HEAP = 0x50000000; HEAPSZ = 0x10000000
STACK = 0x70000000; STACKSZ = 0x800000; END = 0x42000000; FAKE = 0x43000000
mu.mem_map(TRAMP, 0x10000, UC_PROT_ALL); mu.mem_map(SYMT, 0x100000, UC_PROT_ALL)
mu.mem_map(HEAP, HEAPSZ, UC_PROT_ALL); mu.mem_map(STACK, STACKSZ, UC_PROT_ALL)
mu.mem_map(END, 0x1000, UC_PROT_ALL); mu.mem_map(FAKE, 0x100000, UC_PROT_ALL)
RET = struct.pack("<I", 0xD65F03C0)
for i in range(0x10000 // 4): mu.mem_write(TRAMP + 4 * i, RET)
for i in range(0x100000 // 4): mu.mem_write(SYMT + 4 * i, RET)
for i in range(GOTN):
    mu.mem_write(GOT + 8 * i, struct.pack("<Q", TRAMP + 16 * i))

heap = [HEAP + 0x1000]
def alloc(n):
    p = heap[0]; heap[0] = (heap[0] + max(n, 16) + 15) & ~15
    return p
syms = []; symidx = {}
log = {"got_writes": {}, "dlsym": [], "dlopen": [], "unres_calls": collections.Counter(), "sym_calls": collections.Counter(),
       "svc": collections.Counter(), "content_writes": collections.Counter(), "notes": []}

def rs(a, n=256):
    b = bytes(mu.mem_read(a, n)); return b.split(b"\0")[0].decode("latin1")
def X(i): return mu.reg_read(UC_ARM64_REG_X0 + i) if i < 29 else None
def setx0(v): mu.reg_write(UC_ARM64_REG_X0, v & 0xffffffffffffffff)

def libc(name):
    a0, a1, a2 = X(0), X(1), X(2)
    if name in ("malloc",): setx0(alloc(a0))
    elif name == "calloc": p = alloc(a0 * a1); setx0(p)
    elif name in ("realloc",):
        p = alloc(a1)
        if a0: mu.mem_write(p, bytes(mu.mem_read(a0, min(a1, 0x10000))))
        setx0(p)
    elif name == "free": setx0(0)
    elif name in ("memcpy", "memmove", "__memcpy_chk"):
        if a2 and a2 < 0x4000000: mu.mem_write(a0, bytes(mu.mem_read(a1, a2)))
        setx0(a0)
    elif name in ("memset", "__memset_chk"):
        if a2 and a2 < 0x4000000: mu.mem_write(a0, bytes([a1 & 0xff]) * a2)
        setx0(a0)
    elif name == "bzero":
        if a1 and a1 < 0x4000000: mu.mem_write(a0, b"\0" * a1)
    elif name == "strlen": setx0(len(rs(a0, 4096)))
    elif name in ("strcmp", "strncmp"):
        s1, s2 = rs(a0, 4096), rs(a1, 4096)
        if name == "strncmp": s1, s2 = s1[:a2], s2[:a2]
        setx0((s1 > s2) - (s1 < s2))
    elif name in ("strcpy", "strlcpy", "strncpy"):
        s = rs(a1, 4096).encode() + b"\0"; mu.mem_write(a0, s if name == "strcpy" else s[:max(a2, 1)]); setx0(a0)
    elif name in ("strdup",):
        s = rs(a0, 4096).encode() + b"\0"; p = alloc(len(s)); mu.mem_write(p, s); setx0(p)
    elif name in ("mmap",):
        p = alloc(a1 + 0x4000); p = (p + 0x3fff) & ~0x3fff; heap[0] = max(heap[0], p + a1); setx0(p)
    elif name in ("read", "pread", "open", "openat", "__open", "stat", "lstat", "access", "fopen", "sysctl", "sysctlbyname", "getenv"):
        setx0(0xffffffffffffffff if name not in ("fopen", "getenv") else 0)
    elif name == "dlopen":
        log["dlopen"].append(rs(a0) if a0 else None); setx0(FAKE + 0x100 * len(log["dlopen"]))
    elif name == "dlsym":
        n = rs(a1)
        log["dlsym"].append(n)
        if n not in symidx: symidx[n] = len(syms); syms.append(n)
        setx0(SYMT + 16 * symidx[n])
    elif name in ("_dyld_image_count",): setx0(1)
    elif name in ("_dyld_get_image_header",): setx0(0)
    elif name in ("_dyld_get_image_name",): setx0(0)
    elif name in ("getpid", "getppid"): setx0(1234)
    else: setx0(0)

def hook_tramp(uc, addr, size, ud):
    i = (addr - TRAMP) // 16
    ga = GOT + 8 * i
    if ga in BOUND: libc(BOUND[ga])
    else: log["unres_calls"]["%x<-%x" % (ga - B, uc.reg_read(UC_ARM64_REG_LR) - B)] += 1; setx0(0)
def hook_sym(uc, addr, size, ud):
    k = (addr - SYMT) // 16
    n = syms[k] if k < len(syms) else "?"
    log["sym_calls"][n] += 1
    libc(n.lstrip("_") if n.startswith("_") and n.lstrip("_") in ("malloc", "free") else n)
def hook_got_w(uc, acc, addr, size, val, ud):
    log["got_writes"][hex(addr - B)] = val
def hook_content_w(uc, acc, addr, size, val, ud):
    log["content_writes"][hex((addr - B) & ~0xfff)] += size
def hook_intr(uc, intno, ud):
    pc = uc.reg_read(UC_ARM64_REG_PC)
    x16 = uc.reg_read(UC_ARM64_REG_X16)
    log["svc"]["%x:%d" % (pc - B, x16)] += 1
    if x16 == 169 and X(1) == 0 and X(2):          # csops(pid, CS_OPS_STATUS, &flags, 4)
        uc.mem_write(X(2), struct.pack("<I", 0x00003301))
    nz = uc.reg_read(UC_ARM64_REG_NZCV) & ~(1 << 29)   # carry clear = success
    uc.reg_write(UC_ARM64_REG_NZCV, nz)
    setx0(0)

mu.hook_add(UC_HOOK_CODE, hook_tramp, begin=TRAMP, end=TRAMP + 0x10000)
mu.hook_add(UC_HOOK_CODE, hook_sym, begin=SYMT, end=SYMT + 0x100000)
mu.hook_add(UC_HOOK_MEM_WRITE, hook_got_w, begin=GOT, end=GOT + 0x7E8)
mu.hook_add(UC_HOOK_MEM_WRITE, hook_content_w, begin=B + 0xBC0000, end=B + 0xD20000)
mu.hook_add(UC_HOOK_INTR, hook_intr)
# anti-emulation: LDAXR; STR same addr; STLXR -> on real HW the monitor is cleared and STLXR fails (status=1)
def hook_excl(uc, addr, size, ud):
    uc.reg_write(UC_ARM64_REG_X10, 1); log["notes"].append("excl-monitor fix @%x" % addr)
mu.hook_add(UC_HOOK_CODE, hook_excl, begin=B + 0x8AF14, end=B + 0x8AF14)

def unm(uc, acc, addr, size, val, ud):
    log["notes"].append("unmapped %d @%x pc=%x" % (acc, addr, uc.reg_read(UC_ARM64_REG_PC)))
    try: uc.mem_map(addr & ~0xfff, 0x1000, UC_PROT_ALL); return len(log["notes"]) < 200
    except UcError: return False
mu.hook_add(UC_HOOK_MEM_UNMAPPED, unm)

WATCH = {0x13CFCC:"sub_13CFCC",0x11AC14:"sub_11AC14",0x138E68:"sub_138E68",0x1384E4:"sub_1384E4",0x12CA8C:"sub_12CA8C",
         0x12B274:"sub_12B274",0x81EB8:"decrypt_81EB8",0x13670C:"sub_13670C",0x13D1F8:"sub_13D1F8",0x122678:"free_122678",
         0xA6D90:"sub_A6D90",0x1432B8:"FAIL_1432B8",0x12EEA4:"sub_12EEA4",0x139D2C:"sub_139D2C",0x1380A0:"sub_1380A0",0xA6DA4:"wbaes_A6DA4"}
log["trace"] = []
pending = {}
def hook_watch(uc, addr, size, ud):
    nm = WATCH[addr - B]; args = [X(i) for i in range(6)]; lr = uc.reg_read(UC_ARM64_REG_LR)
    log["trace"].append("%s(%s) lr=%x" % (nm, ",".join("%x" % a for a in args), lr - B))
    if nm == "decrypt_81EB8": pending[lr] = (nm, args)
for a in WATCH: mu.hook_add(UC_HOOK_CODE, hook_watch, begin=B + a, end=B + a)
def hook_ret(uc, addr, size, ud):
    if addr in pending:
        nm, args = pending.pop(addr)
        n = args[3]; buf = args[4]
        try:
            data = bytes(uc.mem_read(buf, min(n, 0x400000)))
            fn = OUT + ".dec_%x.bin" % buf; open(fn, "wb").write(data)
            log["trace"].append("  -> dumped %d bytes to %s ret=%x" % (len(data), fn, X(0)))
        except UcError as e: log["trace"].append("  -> dump fail %s" % e)
mu.hook_add(UC_HOOK_BLOCK, hook_ret)
log["strdec"] = []
spend = {}
def hook_sd(uc, addr, size, ud):
    spend[uc.reg_read(UC_ARM64_REG_LR)] = (X(0), X(1), X(2), uc.reg_read(UC_ARM64_REG_LR))
mu.hook_add(UC_HOOK_CODE, hook_sd, begin=B + 0x1352A4, end=B + 0x1352A4)
def hook_sd_ret(uc, addr, size, ud):
    if addr in spend:
        a0, a1, a2, lr = spend.pop(addr)
        try: out = bytes(uc.mem_read(a1, min(a2, 512)))
        except UcError: out = b""
        log["strdec"].append(["%x" % (a0 - B if a0 >= B else a0), a2, out.hex(), "%x" % (lr - B)])
mu.hook_add(UC_HOOK_BLOCK, hook_sd_ret)

def call(fn, args=(), limit=400_000_000):
    mu.reg_write(UC_ARM64_REG_SP, STACK + STACKSZ - 0x1000)
    mu.reg_write(UC_ARM64_REG_LR, END)
    for i, a in enumerate(args): mu.reg_write(UC_ARM64_REG_X0 + i, a)
    try:
        mu.emu_start(fn, END, count=limit)
        return "ok"
    except UcError as e:
        return "err %s pc=%x lr=%x" % (e, mu.reg_read(UC_ARM64_REG_PC), mu.reg_read(UC_ARM64_REG_LR))

res = []
for k in range(int(sys.argv[4]) if len(sys.argv) > 4 else 8):
    r = call(B + ENTRY, (0x40,))
    flag = mu.mem_read(B + 0x1BCEF8, 1)[0]
    res.append((k, r, flag))
    if r != "ok": break
INITS = [0x3cfac, 0x36308, 0x3f43c, 0x48758, 0x48884, 0x754ac, 0x75a74, 0x76cac, 0x15a6a0, 0x199e38]
if len(sys.argv) > 5 and sys.argv[5] == "inits":
    for f in INITS:
        r = call(B + f, (0,), limit=200_000_000)
        res.append(("init_%x" % f, r, len(log["strdec"])))
log["runs"] = res
log["syms"] = syms
log["unres_calls"] = dict(log["unres_calls"]); log["sym_calls"] = dict(log["sym_calls"])
log["svc"] = dict(log["svc"]); log["content_writes"] = dict(log["content_writes"])
# dump decrypted content region for later string decryption
open(OUT + ".content.bin", "wb").write(bytes(mu.mem_read(B + 0xBC0000, 0x160000)))
open(OUT + ".got.bin", "wb").write(bytes(mu.mem_read(GOT, 0x7E8)))
json.dump(log, open(OUT, "w"), indent=1, default=str)
print("runs", res); print("dlsym", len(log["dlsym"]), "got_writes", len(log["got_writes"]), "unres", len(log["unres_calls"]),
      "content pages", len(log["content_writes"]), "svc", len(log["svc"]))
