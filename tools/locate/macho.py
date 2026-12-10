"""Minimal arm64 Mach-O reader used by the locator and the decryptors.

Parses segments, sections, LC_DYLD_INFO(_ONLY) rebase and bind opcodes,
LC_FUNCTION_STARTS, LC_UUID, LC_ENCRYPTION_INFO_64 and the stub table.
Section lookup by name uses the protector's own name hash (h = h*31 + c over
the 16-byte zero-padded name), so it also works for the virtual section table
inside __DATA0,__content0.
"""
import hashlib, struct

LC_SEGMENT_64, LC_DYLD_INFO, LC_DYLD_INFO_ONLY = 0x19, 0x22, 0x80000022
LC_FUNCTION_STARTS, LC_UUID, LC_ENCRYPTION_INFO_64 = 0x26, 0x1B, 0x2C


def name_hash(name):
    """h = h*31 + c over the 16-byte zero-padded name (u32)."""
    v = 0
    for c in (name.encode() if isinstance(name, str) else name).ljust(16, b"\0")[:16]:
        v = (v * 31 + c) & 0xFFFFFFFF
    return v


def thin(d):
    """arm64 slice of a thin or fat Mach-O, or None."""
    if d[:4] == b"\xcf\xfa\xed\xfe":
        return d
    if d[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        is64 = d[3] == 0xBF
        for i in range(struct.unpack_from(">I", d, 4)[0]):
            if is64:
                cpu, _, off, size = struct.unpack_from(">iiQQ", d, 8 + 32 * i)
            else:
                cpu, _, off, size = struct.unpack_from(">iiII", d, 8 + 20 * i)
            if cpu == 0x0100000C:
                return d[off:off + size]
    return None


def _uleb(d, i):
    v = s = 0
    while True:
        b = d[i]; i += 1
        v |= (b & 0x7F) << s; s += 7
        if b < 0x80:
            return v, i


def _sleb(d, i):
    v = s = 0
    while True:
        b = d[i]; i += 1
        v |= (b & 0x7F) << s; s += 7
        if b < 0x80:
            if b & 0x40:
                v -= 1 << s
            return v, i


class MachO:
    def __init__(self, data):
        d = thin(data)
        if d is None:
            raise ValueError("not an arm64 Mach-O")
        self.d = d
        self.sha256 = hashlib.sha256(d).hexdigest()
        self.segs, self.sects = [], []      # (name, vm, vs, fo, fs) / (seg, sect, addr, size, fileoff)
        self.uuid = self.cryptid = None
        self._dyld = self._fstarts = None
        n = struct.unpack_from("<I", d, 16)[0]
        off = 32
        for _ in range(n):
            cmd, sz = struct.unpack_from("<II", d, off)
            if cmd == LC_SEGMENT_64:
                name = d[off + 8:off + 24].rstrip(b"\0").decode()
                vm, vs, fo, fs = struct.unpack_from("<QQQQ", d, off + 24)
                self.segs.append((name, vm, vs, fo, fs))
                for i in range(struct.unpack_from("<I", d, off + 64)[0]):
                    s = off + 72 + 80 * i
                    addr, size, fo2 = struct.unpack_from("<QQI", d, s + 32)
                    self.sects.append((d[s + 16:s + 32].rstrip(b"\0").decode(), d[s:s + 16].rstrip(b"\0").decode(),
                                       addr, size, fo2))
            elif cmd in (LC_DYLD_INFO, LC_DYLD_INFO_ONLY):
                self._dyld = struct.unpack_from("<10I", d, off + 8)
            elif cmd == LC_FUNCTION_STARTS:
                self._fstarts = struct.unpack_from("<II", d, off + 8)
            elif cmd == LC_UUID:
                b = d[off + 8:off + 24].hex().upper()
                self.uuid = "%s-%s-%s-%s-%s" % (b[:8], b[8:12], b[12:16], b[16:20], b[20:])
            elif cmd == LC_ENCRYPTION_INFO_64:
                self.cryptid = struct.unpack_from("<I", d, off + 16)[0]
            off += sz
        self.base = min(vm for name, vm, vs, fo, fs in self.segs if name != "__PAGEZERO")
        self.end = max(vm + vs for name, vm, vs, fo, fs in self.segs)

    # ---------------------------------------------------------------- memory
    def va2off(self, va):
        for name, vm, vs, fo, fs in self.segs:
            if vm <= va < vm + fs and fs:
                return va - vm + fo
        raise ValueError(hex(va))

    def read(self, va, n):
        o = self.va2off(va)
        return self.d[o:o + n]

    def u32(self, va):
        return struct.unpack("<I", self.read(va, 4))[0]

    def u64(self, va):
        return struct.unpack("<Q", self.read(va, 8))[0]

    def seg(self, name):
        for s in self.segs:
            if s[0] == name:
                return s
        raise KeyError(name)

    def segment_of(self, va):
        for s in self.segs:
            if s[1] <= va < s[1] + s[2]:
                return s[0]
        return None

    def section(self, seg, sect):
        """(addr, size) of a real section, matched by name hash like dp_find_section_by_hash."""
        hs, hc = name_hash(seg), name_hash(sect)
        for sg, sc, a, s, _ in self.sects:
            if name_hash(sg) == hs and name_hash(sc) == hc:
                return a, s
        raise KeyError(seg + "," + sect)

    def has_section(self, seg, sect):
        try:
            self.section(seg, sect)
            return True
        except KeyError:
            return False

    def section_of(self, va):
        for sg, sc, a, s, _ in self.sects:
            if a <= va < a + s:
                return sg + "," + sc
        return None

    def sections(self):
        return {sg + "," + sc: (a, s) for sg, sc, a, s, _ in self.sects}

    # ---------------------------------------------------------------- dyld info
    def rebases(self):
        """List of image-relative pointer slots rebased by dyld (LC_DYLD_INFO rebase opcodes)."""
        if not self._dyld or not self._dyld[1]:
            return []
        d, i, end = self.d, self._dyld[0], self._dyld[0] + self._dyld[1]
        out, seg, addr = [], 0, 0
        while i < end:
            b = d[i]; i += 1
            op, imm = b & 0xF0, b & 0x0F
            if op == 0x00:
                break
            elif op == 0x10:
                pass
            elif op == 0x20:
                seg = imm; addr, i = _uleb(d, i); addr += self.segs[seg][1]
            elif op == 0x30:
                v, i = _uleb(d, i); addr += v
            elif op == 0x40:
                addr += imm * 8
            elif op == 0x50:
                for _ in range(imm):
                    out.append(addr); addr += 8
            elif op == 0x60:
                c, i = _uleb(d, i)
                for _ in range(c):
                    out.append(addr); addr += 8
            elif op == 0x70:
                v, i = _uleb(d, i); out.append(addr); addr += 8 + v
            elif op == 0x80:
                c, i = _uleb(d, i); sk, i = _uleb(d, i)
                for _ in range(c):
                    out.append(addr); addr += 8 + sk
        return out

    def binds(self):
        """{slot address: symbol name} from the (non-lazy) bind opcodes."""
        if not self._dyld or not self._dyld[3]:
            return {}
        d, i, end = self.d, self._dyld[2], self._dyld[2] + self._dyld[3]
        out, seg, addr, sym = {}, 0, 0, None
        while i < end:
            b = d[i]; i += 1
            op, imm = b & 0xF0, b & 0x0F
            if op in (0x00, 0x10, 0x30, 0x50):
                pass
            elif op == 0x20:
                _, i = _uleb(d, i)
            elif op == 0x40:
                j = d.index(b"\0", i); sym = d[i:j].decode(); i = j + 1
            elif op == 0x60:
                _, i = _sleb(d, i)
            elif op == 0x70:
                seg = imm; addr, i = _uleb(d, i); addr += self.segs[seg][1]
            elif op == 0x80:
                v, i = _uleb(d, i); addr = (addr + v) & 0xFFFFFFFFFFFFFFFF
            elif op == 0x90:
                out[addr] = sym; addr += 8
            elif op == 0xA0:
                out[addr] = sym; v, i = _uleb(d, i); addr += 8 + v
            elif op == 0xB0:
                out[addr] = sym; addr += 8 + imm * 8
            elif op == 0xC0:
                c, i = _uleb(d, i); sk, i = _uleb(d, i)
                for _ in range(c):
                    out[addr] = sym; addr += 8 + sk
        return out

    def rebased_targets(self):
        """{slot: target} for every rebased pointer (non-chained format: the file holds the target VA)."""
        return {a: self.u64(a) for a in self.rebases() if self.segment_of(a) and self._file_backed(a)}

    def _file_backed(self, va):
        try:
            self.va2off(va)
            return True
        except ValueError:
            return False

    def function_starts(self):
        if not self._fstarts:
            return []
        d, i, end = self.d, self._fstarts[0], self._fstarts[0] + self._fstarts[1]
        out, addr = [], self.base
        while i < end:
            v, i = _uleb(d, i)
            if v == 0:
                break
            addr += v; out.append(addr)
        return out

    # ---------------------------------------------------------------- structures
    def pointer_list(self, seg, sect):
        if not self.has_section(seg, sect):
            return []
        a, s = self.section(seg, sect)
        return [self.u64(a + i) for i in range(0, s, 8)]

    def interpose(self):
        """[(replacement, slot of the original, bound symbol)] from __DATA,__interpose."""
        if not self.has_section("__DATA", "__interpose"):
            return []
        a, s = self.section("__DATA", "__interpose")
        b = self.binds()
        return [(self.u64(a + i), a + i + 8, b.get(a + i + 8)) for i in range(0, s, 16)]

    def stubs(self):
        """{stub address: GOT slot} for __TEXT,__stubs (ADRP x16; LDR x16,[x16,#o]; BR x16)."""
        out = {}
        if not self.has_section("__TEXT", "__stubs"):
            return out
        a, s = self.section("__TEXT", "__stubs")
        for ea in range(a, a + s - 8, 4):
            w0, w1 = struct.unpack("<II", self.read(ea, 8))
            if (w0 & 0x9F00001F) == 0x90000010 and (w1 & 0xFFC003FF) == 0xF9400210:
                imm = ((w0 >> 5) & 0x7FFFF) << 2 | ((w0 >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                out[ea] = (ea & ~0xFFF) + (imm << 12) + ((w1 >> 10) & 0xFFF) * 8
        return out

    def vtable(self):
        """Virtual section table at the start of __DATA0,__content0.

        u32 size | nonce8 | ... | 0x2C-byte entries {seg[16], sect[16], u64 addr, u32 size} from +0x24.
        Returns (table address, nonce8, {sectname: (segname, addr, size)}).
        """
        base, _ = self.section("__DATA0", "__content0")
        total = self.u32(base)
        out, p = {}, base + 0x24
        while p + 0x2C <= base + total + 4:
            e = self.read(p, 0x2C)
            seg = e[:16].rstrip(b"\0").decode(errors="replace")
            sect = e[16:32].rstrip(b"\0").decode(errors="replace")
            if not seg:
                break
            addr, size = struct.unpack_from("<QI", e, 32)
            out[sect] = (seg, addr, size)
            p += 0x2C
        return base, self.read(base + 4, 8), out

    def vsection(self, sect):
        """Virtual section lookup by name hash, like dp_read_section_value."""
        h = name_hash(sect)
        for k, v in self.vtable()[2].items():
            if name_hash(k) == h:
                return v
        raise KeyError(sect)
