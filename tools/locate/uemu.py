"""Unicorn image loader for ios_runtime at an arbitrary slide.

Maps every segment at `base + vmaddr`, applies the dyld rebases, and points
every import slot (dyld binds plus the decrypted __content10 import table, if
given) at a named RET stub. A few libc functions are modelled; any other
import returns 0 and is logged. All addresses passed in and out of `call` are
absolute (already slid); use `img(va)` to convert image-relative addresses.
"""
import struct
from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL, UC_HOOK_CODE, UcError
from unicorn.arm64_const import (UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC,
                                 UC_ARM64_REG_X29, UC_ARM64_REG_CPACR_EL1)

STUBS, HEAP, STACK, END = 0x40000000, 0x50000000, 0x70000000, 0x42000000
RET = 0xD65F03C0


class Image:
    def __init__(self, m, base=0x100000000, imports=None, heap_size=0x4000000, rebase=True):
        self.m, self.base = m, base
        if base + m.end > STUBS and base < STACK + 0x200000:
            raise ValueError("slide %#x overlaps the emulator scratch regions" % base)
        uc = self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)          # enable FP/SIMD
        for name, vm, vs, fo, fs in m.segs:
            if name == "__PAGEZERO" or vs == 0:
                continue
            lo, hi = vm & ~0x3FFF, (vm + vs + 0x3FFF) & ~0x3FFF
            uc.mem_map(base + lo, hi - lo, UC_PROT_ALL)
            if fs:
                uc.mem_write(base + vm, m.d[fo:fo + min(fs, vs)])
        if rebase:
            for slot, tgt in m.rebased_targets().items():
                uc.mem_write(base + slot, struct.pack("<Q", base + tgt))
        uc.mem_map(STUBS, 0x100000, UC_PROT_ALL)
        uc.mem_map(HEAP, heap_size, UC_PROT_ALL)
        uc.mem_map(STACK, 0x200000, UC_PROT_ALL)
        uc.mem_map(END, 0x1000, UC_PROT_ALL)
        uc.mem_write(END, struct.pack("<I", RET))
        self.heap = HEAP + 0x1000
        self.heap_end = HEAP + heap_size
        self.names, self.slots, self.unknown = {}, {}, []
        names = {a: s.lstrip("_") for a, s in m.binds().items()}
        for slot, sym in (imports or {}).items():
            names[slot] = sym.lstrip("_")
        for k, (slot, sym) in enumerate(sorted(names.items())):
            stub = STUBS + 8 * k
            uc.mem_write(stub, struct.pack("<I", RET))
            if m.segment_of(slot):
                uc.mem_write(base + slot, struct.pack("<Q", stub))
            self.names[stub] = sym
            self.slots[sym] = slot
        uc.hook_add(UC_HOOK_CODE, self._stub, begin=STUBS, end=STUBS + 0xFFFFF)
        self.models = {"malloc": self._malloc, "calloc": self._calloc, "free": lambda x: 0,
                       "memcpy": self._memcpy, "memmove": self._memcpy, "memset": self._memset,
                       "bzero": self._bzero, "__bzero": self._bzero, "strlen": self._strlen}

    # ------------------------------------------------------------ helpers
    def img(self, va):
        return self.base + va

    def x(self, i):
        return self.uc.reg_read(UC_ARM64_REG_X0 + i)

    def alloc(self, n, data=None):
        p = self.heap
        self.heap = (self.heap + max(n, 16) + 15) & ~15
        if self.heap > self.heap_end:
            raise MemoryError("emulator heap exhausted")
        if data is not None:
            self.uc.mem_write(p, data)
        return p

    def read(self, a, n):
        return bytes(self.uc.mem_read(a, n))

    def write(self, a, b):
        self.uc.mem_write(a, b)

    def cstr(self, a, n=4096):
        return self.read(a, n).split(b"\0")[0]

    # ------------------------------------------------------------ libc models
    def _malloc(self, x):
        return self.alloc(x[0])

    def _calloc(self, x):
        p = self.alloc(x[0] * x[1]); self.write(p, b"\0" * (x[0] * x[1])); return p

    def _memcpy(self, x):
        if x[2]:
            self.write(x[0], self.read(x[1], x[2]))
        return x[0]

    def _memset(self, x):
        if x[2]:
            self.write(x[0], bytes([x[1] & 0xFF]) * x[2])
        return x[0]

    def _bzero(self, x):
        if x[1]:
            self.write(x[0], b"\0" * x[1])
        return 0

    def _strlen(self, x):
        return len(self.cstr(x[0]))

    def _stub(self, uc, addr, size, ud):
        n = self.names.get(addr, "?")
        self._cur = n
        args = [self.x(i) for i in range(6)]
        f = self.models.get(n)
        if f is None:
            self.unknown.append(n)
            r = 0
        else:
            r = f(args)
        uc.reg_write(UC_ARM64_REG_X0, (r or 0) & 0xFFFFFFFFFFFFFFFF)

    # ------------------------------------------------------------ calls
    def call(self, fn, args=(), count=200_000_000):
        uc = self.uc
        uc.reg_write(UC_ARM64_REG_SP, STACK + 0x1F0000)
        uc.reg_write(UC_ARM64_REG_X29, 0)
        uc.reg_write(UC_ARM64_REG_LR, END)
        for i, v in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + i, v & 0xFFFFFFFFFFFFFFFF)
        uc.emu_start(fn, END, count=count)
        return uc.reg_read(UC_ARM64_REG_X0)


class WhiteBox:
    """Run the in-binary white-box AES functions on the decrypted __content9 tables."""

    def __init__(self, m, tables, wb1, table_ptr, wb2=None, imports=None, base=0x100000000):
        self.e = Image(m, base=base, imports=imports, heap_size=0x4000000)
        self.tb = self.e.alloc(len(tables) + 0x1000, tables)
        self.e.write(self.e.img(table_ptr), struct.pack("<Q", self.tb))
        self.wb1, self.wb2 = self.e.img(wb1), (self.e.img(wb2) if wb2 else None)
        self.inp = self.e.alloc(0x1000)
        self.out = self.e.alloc(0x1000)
        self.pp = self.e.alloc(0x100)
        self.mark = self.e.heap

    def dec(self, data, iv_ptr=0):
        """WB-1(iv|0, in, out, n)."""
        self.e.write(self.inp, data)
        self.e.call(self.wb1, (iv_ptr, self.inp, self.out, len(data)))
        return self.e.read(self.out, len(data))

    def dec_va(self, va, n):
        return self.dec(self.e.m.read(va, n))

    def unwrap(self, data):
        """WB-2(in, n, &out, &outlen, tables) -> (ret, plaintext or None)."""
        self.e.heap = self.mark
        self.e.write(self.inp, data)
        self.e.write(self.pp, b"\0" * 16)
        r = self.e.call(self.wb2, (self.inp, len(data), self.pp, self.pp + 8, self.tb)) & 0xFFFFFFFF
        p, n = struct.unpack("<QQ", self.e.read(self.pp, 16))
        return r, (self.e.read(p, n) if r == 0 else None)

    def poke_table(self, off, data):
        self.e.write(self.tb + off, data)
