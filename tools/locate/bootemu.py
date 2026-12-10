"""Emulate dp_bootstrap_lazy_init (the malloc-interpose lazy init) with unicorn at a non-zero slide.

The anti-emulation checks are answered the way real hardware answers them:
the exclusive-monitor probe reports a failed STLXR, raw SVCs succeed with
carry clear, and csops returns CS_VALID|CS_HARD|CS_KILL|CS_ENFORCEMENT|CS_REQUIRE_LV.
Records the entry arguments of every function, the dlsym names and the GOT
contents after the protector's own import binder has run.
"""
import struct
from unicorn import UC_HOOK_CODE, UC_HOOK_BLOCK, UC_HOOK_INTR, UC_HOOK_MEM_UNMAPPED, UC_PROT_ALL, UcError
from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_X16, UC_ARM64_REG_PC, UC_ARM64_REG_LR, UC_ARM64_REG_NZCV
from uemu import Image, HEAP

SYMT, FAKE = 0x41000000, 0x43000000


class Boot:
    def __init__(self, m, base, entry, probe, status_reg, starts, done_flag=None, max_args=64):
        self.m, self.base = m, base
        ga, gs = m.section("__DATA", "__got")
        self.got = (ga, gs)
        bound = {a: n.lstrip("_") for a, n in m.binds().items()}
        unbound = {a: "?unbound_%x" % a for a in range(ga, ga + gs, 8) if a not in bound}
        self.e = e = Image(m, base=base, imports=unbound, heap_size=0x10000000)
        uc = e.uc
        uc.mem_map(SYMT, 0x100000, UC_PROT_ALL)
        uc.mem_map(FAKE, 0x100000, UC_PROT_ALL)
        uc.mem_write(SYMT, struct.pack("<I", 0xD65F03C0) * (0x100000 // 4))
        self.syms, self.symidx, self.dlopen, self.svc, self.notes = [], {}, [], {}, []
        self._cur = None
        e.models.update({"dlopen": self._dlopen, "dlsym": self._dlsym, "mmap": self._mmap,
                         "realloc": self._realloc, "strcmp": self._strcmp, "strncmp": self._strcmp,
                         "strcpy": self._strcpy, "strlcpy": self._strcpy, "strncpy": self._strcpy, "strdup": self._strdup,
                         "__memcpy_chk": e._memcpy, "__memset_chk": e._memset,
                         "_dyld_image_count": lambda x: 1, "getpid": lambda x: 1234, "getppid": lambda x: 1234})
        for n in ("read", "pread", "open", "openat", "__open", "stat", "lstat", "access", "sysctl", "sysctlbyname"):
            e.models[n] = lambda x: -1
        uc.hook_add(UC_HOOK_CODE, self._sym, begin=SYMT, end=SYMT + 0xFFFFF)
        uc.hook_add(UC_HOOK_INTR, self._intr)
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        reg = UC_ARM64_REG_X0 + status_reg
        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, d: u.reg_write(reg, 1), begin=base + probe, end=base + probe)
        self.starts = set(base + a for a in starts)
        self.entries, self.max_args = {}, max_args
        uc.hook_add(UC_HOOK_BLOCK, self._block)
        self.entry, self.done_flag = base + entry, done_flag
        self.trace, self.watch, self.ret_hooks, self.dumps = [], {}, {}, []

    def watch_calls(self, names):
        """Log every entry of the given {image address: name} functions with x0..x5 and the return address."""
        for a, n in names.items():
            self.watch[self.base + a] = n
            self.e.uc.hook_add(UC_HOOK_CODE, self._watched, begin=self.base + a, end=self.base + a)

    def _watched(self, uc, addr, size, ud):
        rel = lambda v: "%x" % (v - self.base) if self.base <= v < self.base + self.m.end else "%x" % v
        self.trace.append("%s(%s) lr=%s" % (self.watch[addr], ",".join(rel(self.e.x(i)) for i in range(6)),
                                            rel(uc.reg_read(UC_ARM64_REG_LR))))

    def on_return(self, func, enter, leave):
        """enter(args) -> ctx at function entry; leave(ctx) when control returns to the caller."""
        def ent(uc, addr, size, ud):
            lr = uc.reg_read(UC_ARM64_REG_LR)
            self.ret_hooks[lr] = (leave, enter([self.e.x(i) for i in range(8)]))
        self.e.uc.hook_add(UC_HOOK_CODE, ent, begin=self.base + func, end=self.base + func)

    def dump_decrypt(self, func, prefix):
        """Save the plaintext buffer of dp_decrypt_section(…, iv, ct, n, out, …) after it returns."""
        def leave(ctx):
            n, buf, src = ctx
            path = "%s.dec_%x.bin" % (prefix, src - 4 - self.base)
            open(path, "wb").write(self.e.read(buf, n))
            self.dumps.append(path)
        self.on_return(func, lambda x: (x[3], x[4], x[1]), leave)

    # ------------------------------------------------------------ imports
    def _dlopen(self, x):
        self.dlopen.append(self.e.cstr(x[0]).decode("latin1") if x[0] else None)
        return FAKE + 0x100 * len(self.dlopen)

    def _dlsym(self, x):
        n = self.e.cstr(x[1]).decode("latin1")
        if n not in self.symidx:
            self.symidx[n] = len(self.syms)
            self.syms.append(n)
        return SYMT + 16 * self.symidx[n]

    def _realloc(self, x):
        p = self.e.alloc(x[1])
        if x[0]:
            self.e.write(p, self.e.read(x[0], min(x[1], 0x10000)))
        return p

    def _strcmp(self, x):
        a, b = self.e.cstr(x[0]), self.e.cstr(x[1])
        if self._cur == "strncmp":
            a, b = a[:x[2]], b[:x[2]]
        return (a > b) - (a < b)

    def _strcpy(self, x):
        s = self.e.cstr(x[1]) + b"\0"
        self.e.write(x[0], s if self._cur == "strcpy" else s[:max(x[2], 1)])
        return x[0]

    def _strdup(self, x):
        s = self.e.cstr(x[0]) + b"\0"
        return self.e.alloc(len(s), s)

    def _mmap(self, x):
        p = (self.e.alloc(x[1] + 0x4000) + 0x3FFF) & ~0x3FFF
        self.e.heap = max(self.e.heap, p + x[1])
        return p

    def _sym(self, uc, addr, size, ud):
        k = (addr - SYMT) // 16
        n = self.syms[k] if k < len(self.syms) else "?"
        self._cur = n.lstrip("_")
        f = self.e.models.get(self._cur)
        r = f([self.e.x(i) for i in range(6)]) if f else 0
        uc.reg_write(UC_ARM64_REG_X0, (r or 0) & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------ kernel / faults
    def _intr(self, uc, intno, ud):
        pc, num = uc.reg_read(UC_ARM64_REG_PC), uc.reg_read(UC_ARM64_REG_X16)
        k = "%x:%d" % (pc - self.base, num)
        self.svc[k] = self.svc.get(k, 0) + 1
        if num == 169 and self.e.x(1) == 0 and self.e.x(2):     # csops(pid, CS_OPS_STATUS, &flags, 4)
            uc.mem_write(self.e.x(2), struct.pack("<I", 0x3301))
        uc.reg_write(UC_ARM64_REG_NZCV, uc.reg_read(UC_ARM64_REG_NZCV) & ~(1 << 29))
        uc.reg_write(UC_ARM64_REG_X0, 0)

    def _unmapped(self, uc, acc, addr, size, val, ud):
        self.notes.append("unmapped access %d @%#x pc=%#x" % (acc, addr, uc.reg_read(UC_ARM64_REG_PC)))
        try:
            uc.mem_map(addr & ~0xFFF, 0x1000, UC_PROT_ALL)
            return len(self.notes) < 200
        except UcError:
            return False

    def _block(self, uc, addr, size, ud):
        if addr in self.ret_hooks:
            leave, ctx = self.ret_hooks.pop(addr)
            leave(ctx)
        if addr in self.starts:
            lst = self.entries.setdefault(addr - self.base, [])
            if len(lst) < self.max_args:
                lst.append(tuple((self.e.x(i) - self.base) if self.base <= self.e.x(i) < self.base + self.m.end
                                 else self.e.x(i) for i in range(8)))

    # ------------------------------------------------------------ run / results
    def run(self, tries=3, limit=400_000_000):
        self.runs = []
        for i in range(tries):
            try:
                self.e.call(self.entry, (0x40,), count=limit)
                r = "ok"
            except UcError as ex:
                r = "error %s pc=%#x" % (ex, self.e.uc.reg_read(UC_ARM64_REG_PC))
            done = self.e.read(self.base + self.done_flag, 1)[0] if self.done_flag is not None else None
            self.runs.append((i, r, done))
            if done or r != "ok":
                break
        return self.runs

    def call(self, func, args=(), limit=200_000_000):
        try:
            self.e.call(self.base + func, args, count=limit)
            return "ok"
        except UcError as ex:
            return "error %s pc=%#x" % (ex, self.e.uc.reg_read(UC_ARM64_REG_PC))

    def got_map(self):
        ga, gs = self.got
        raw = self.e.read(self.base + ga, gs)
        out = {}
        for i in range(0, gs, 8):
            v = struct.unpack_from("<Q", raw, i)[0]
            if SYMT <= v < SYMT + 0x100000 and (v - SYMT) // 16 < len(self.syms):
                out[ga + i] = self.syms[(v - SYMT) // 16]
            elif v in self.e.names and not self.e.names[v].startswith("?"):
                out[ga + i] = self.e.names[v]
        return out

    def find_pointer_to(self, prefix):
        """Image-relative address of the __DATA qword that points at a heap buffer starting with `prefix`."""
        heap = self.e.read(HEAP, self.e.heap - HEAP)
        k = heap.find(prefix)
        if k < 0:
            return None
        target = HEAP + k
        for name, vm, vs, fo, fs in self.m.segs:
            if name != "__DATA":
                continue
            raw = self.e.read(self.base + vm, vs)
            j = raw.find(struct.pack("<Q", target))
            while j >= 0 and j % 8:
                j = raw.find(struct.pack("<Q", target), j + 1)
            if j >= 0:
                return vm + j
        return None
