"""Light AArch64 scanner: function starts, call graph and ADRP-based data references.

Only the instruction classes needed for cross-references are decoded (ADRP,
ADD/SUB immediate, LDR/STR unsigned offset, BL, B, SVC, exclusive loads and
stores). Every other instruction conservatively invalidates its destination
register. Register values are tracked linearly from each function start, which
matches how the flattened code keeps page addresses in callee-saved registers.
"""
import struct
from bisect import bisect_right

LDST = {  # (mask, value) -> (size, is_store)
    0xF9400000: (8, False), 0xB9400000: (4, False), 0x79400000: (2, False), 0x39400000: (1, False),
    0xF9000000: (8, True), 0xB9000000: (4, True), 0x79000000: (2, True), 0x39000000: (1, True),
    0xFD400000: (8, False), 0x3DC00000: (16, False), 0xB9800000: (4, False),
}


def sx(v, bits):
    return v - (1 << bits) if v & (1 << (bits - 1)) else v


class Insn:
    __slots__ = ()


class Scan:
    """Decode __TEXT,__text once and derive functions, calls and references."""

    def __init__(self, m, extra_starts=()):
        self.m = m
        self.ta, self.ts = m.section("__TEXT", "__text")
        raw = m.read(self.ta, self.ts)
        self.words = struct.unpack("<%dI" % (len(raw) // 4), raw[:len(raw) & ~3])
        self._find_starts(extra_starts)
        self._resolve()

    # ------------------------------------------------------------ helpers
    def ea(self, i):
        return self.ta + 4 * i

    def word(self, ea):
        return self.words[(ea - self.ta) // 4]

    def in_text(self, a):
        return self.ta <= a < self.ta + self.ts

    def func_of(self, ea):
        i = bisect_right(self.starts, ea) - 1
        return self.starts[i] if i >= 0 else None

    def func_end(self, start):
        i = bisect_right(self.starts, start)
        return self.starts[i] if i < len(self.starts) else self.ta + self.ts

    def _looks_like_entry(self, t):
        """Address-taken code counts as a function only after a terminator or at a prologue."""
        if not self.in_text(t) or t & 3 or t == self.ta:
            return False
        w, p = self.word(t), self.word(t - 4)
        if w == 0xD503237F or (w & 0xFF0003FF) == 0xD10003FF or (w & 0xFFC003E0) == 0xA98003E0:
            return True                                     # PACIBSP / SUB SP,SP / STP ...,[SP,#-n]!
        return p == 0xD65F03C0 or p == 0xD65F0FFF or (p & 0xFC000000) == 0x14000000 or \
            (p & 0xFFE0001F) == 0xD4200000                  # after RET / RETAB / B / BRK

    # ------------------------------------------------------------ pass 1
    def _find_starts(self, extra):
        m, ta = self.m, self.ta
        starts = set(a for a in extra if self.in_text(a))
        starts.add(ta)
        self.bl_sites = []                          # (site, target)
        for i, w in enumerate(self.words):
            if (w & 0xFC000000) == 0x94000000:      # BL
                t = ta + 4 * i + 4 * sx(w & 0x3FFFFFF, 26)
                self.bl_sites.append((ta + 4 * i, t))
                if self.in_text(t):
                    starts.add(t)
        page = [None] * 32                           # address-taken code (ADRP + ADD into __text)
        for i, w in enumerate(self.words):
            if (w & 0x9F000000) == 0x90000000:
                page[w & 31] = ((ta + 4 * i) & ~0xFFF) + (sx(((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3), 21) << 12)
            elif (w & 0xFFC00000) == 0x91000000 and page[(w >> 5) & 31] is not None:
                t = page[(w >> 5) & 31] + ((w >> 10) & 0xFFF)
                if self._looks_like_entry(t):
                    starts.add(t)
            elif (w & 0x9F000000) == 0x10000000:
                t = ta + 4 * i + sx(((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3), 21)
                if self._looks_like_entry(t):
                    starts.add(t)
        for slot, t in m.rebased_targets().items():  # IMPs, constructors, callbacks
            if self.in_text(t):
                starts.add(t)
        for rep, _, _ in m.interpose():
            starts.add(rep)
        starts.update(m.pointer_list("__DATA", "__mod_init_func"))
        self.starts = sorted(a for a in starts if self.in_text(a))

    # ------------------------------------------------------------ pass 2
    def _resolve(self):
        """Per function: data refs (insn, target, size, store), BL calls with known x0..x2, SVC sites."""
        ta, words = self.ta, self.words
        startset = set(self.starts)
        self.refs = []          # (ea, func, target, size, is_store, kind)  kind: 'adr' (address taken) / 'mem'
        self.calls = []         # (ea, func, target, (x0, x1, x2))
        self.svcs = []          # (ea, func)
        self.excl = []          # (ea of the instruction after STLXR, status register, func)
        reg = [None] * 32
        func = None
        for i, w in enumerate(words):
            ea = ta + 4 * i
            if ea in startset:
                reg = [None] * 32
                func = ea
            rd = w & 31
            if (w & 0x9F000000) == 0x90000000:                      # ADRP
                imm = sx(((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3), 21)
                reg[rd] = (ea & ~0xFFF) + (imm << 12)
                continue
            if (w & 0x9F000000) == 0x10000000:                      # ADR
                imm = sx(((w >> 5) & 0x7FFFF) << 2 | ((w >> 29) & 3), 21)
                reg[rd] = ea + imm
                self.refs.append((ea, func, ea + imm, 0, False, "adr"))
                continue
            if (w & 0xFF000000) in (0x91000000, 0xD1000000):        # ADD/SUB Xd, Xn, #imm
                rn = (w >> 5) & 31
                imm = ((w >> 10) & 0xFFF) << (12 if w & (1 << 22) else 0)
                base = reg[rn] if rn != 31 else None
                if base is not None:
                    v = base + imm if (w & 0xFF000000) == 0x91000000 else base - imm
                    reg[rd] = v
                    self.refs.append((ea, func, v, 0, False, "adr"))
                else:
                    reg[rd] = None
                continue
            if (w & 0xFFE0FFE0) == 0xAA0003E0:                      # MOV Xd, Xm
                reg[rd] = reg[(w >> 16) & 31]
                continue
            if (w & 0xFFE00C00) == 0x9A800000:                      # CSEL Xd, Xn, Xm: keep the "else" value
                rm, rn = (w >> 16) & 31, (w >> 5) & 31
                reg[rd] = reg[rm] if reg[rm] is not None else reg[rn]
                continue
            cls = w & 0xFFC00000
            if cls in LDST:
                size, st = LDST[cls]
                rn = (w >> 5) & 31
                scale = {0xFD400000: 8, 0x3DC00000: 16, 0xB9800000: 4}.get(cls, size)
                if rn != 31 and reg[rn] is not None:
                    self.refs.append((ea, func, reg[rn] + ((w >> 10) & 0xFFF) * scale, size, st, "mem"))
                if not st:
                    reg[rd] = None
                continue
            if (w & 0xFC000000) == 0x94000000:                      # BL
                t = ea + 4 * sx(w & 0x3FFFFFF, 26)
                self.calls.append((ea, func, t, (reg[0], reg[1], reg[2])))
                for r in list(range(0, 19)) + [30]:
                    reg[r] = None
                continue
            if (w & 0xFC000000) == 0x14000000 or (w & 0xFF000010) == 0x54000000 \
                    or (w & 0x7E000000) in (0x34000000, 0x36000000):
                continue                                             # B, B.cond, CBZ/CBNZ, TBZ/TBNZ
            if (w & 0xFFFFFC1F) in (0xD63F0000,):                   # BLR
                for r in list(range(0, 19)) + [30]:
                    reg[r] = None
                continue
            if (w & 0xFE1F0000) == 0xD61F0000 or w == 0xD65F03C0:   # BR / RET
                continue
            if w == 0xD4000001:                                      # SVC #0
                self.svcs.append((ea, func))
                reg[0] = reg[1] = None
                continue
            if (w & 0x3F000000) == 0x08000000:                      # load/store exclusive
                if (w & 0x00400000) == 0:                            # store exclusive: Ws <- status
                    rs = (w >> 16) & 31
                    if w & (1 << 15) and i >= 2:                    # STLXR (release); check STR + LDAXR before it
                        p1, p2 = words[i - 1], words[i - 2]
                        rn = (w >> 5) & 31
                        if (p2 & 0x3FFFFC00) == 0x085FFC00 and ((p2 >> 5) & 31) == rn and \
                                (p1 & 0xBFFFFC00) == 0xB9000000 and ((p1 >> 5) & 31) == rn:
                            self.excl.append((ea + 4, rs, func))
                    reg[rs] = None
                else:
                    reg[rd] = None
                continue
            if (w & 0x7FC00000) in (0x29400000, 0x28C00000, 0x29C00000) or (w & 0x3FC00000) == 0x2D400000:
                reg[rd] = None; reg[(w >> 10) & 31] = None           # LDP variants
                continue
            if (w & 0x7FC00000) in (0x29000000, 0x28800000, 0x29800000, 0x2D000000):
                continue                                             # STP variants
            if (w & 0x3B200C00) == 0x38000000 or (w & 0x3B200C00) == 0x38200800:
                if (w >> 22) & 3:
                    reg[rd] = None                                   # unscaled / register-offset loads
                continue
            if (w & 0x7F20001F) in (0x6B00001F, 0x2B00001F, 0x7100001F, 0x3100001F, 0x6A00001F) \
                    or (w & 0x7F80001F) in (0x7100001F, 0x3100001F, 0x7200001F):
                continue                                             # CMP/CMN/TST (Rd = ZR)
            if (w & 0xFFFFF000) == 0xD503F000 or (w & 0xFFFFF01F) == 0xD503201F or (w & 0xFFF00000) == 0xD5000000:
                continue                                             # hints / barriers / MSR
            reg[rd] = None

    # ------------------------------------------------------------ queries
    def calls_to(self, target):
        return [c for c in self.calls if c[2] == target]

    def callees(self, func):
        return sorted(set(t for ea, f, t, _ in self.calls if f == func))

    def refs_in(self, func):
        return [r for r in self.refs if r[1] == func]

    def refs_to(self, lo, hi=None):
        hi = lo + 1 if hi is None else hi
        return [r for r in self.refs if lo <= r[2] < hi]
