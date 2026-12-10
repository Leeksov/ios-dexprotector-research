"""Reader for dylibs extracted from an arm64e dyld shared cache (Xcode "iOS DeviceSupport" layout).

Such files keep their shared-cache vmaddrs, have no bind/rebase info, store data pointers in
slide-info v3 form and carry Objective-C metadata already optimized by the cache builder
(relative method lists, method-list arrays). This module only reads them; realav.py maps them.
"""
import os, struct

CACHE_BASE = 0x180000000          # arm64e shared cache base (iOS 15+)

LC_SEGMENT_64, LC_SYMTAB, LC_DYSYMTAB, LC_ID_DYLIB = 0x19, 0x2, 0xB, 0xD


def decode_ptr(v):
    """Slide-info v3 pointer -> vmaddr (auth: 32-bit offset from the cache base)."""
    if v == 0:
        return 0
    if v >> 63:
        return CACHE_BASE + (v & 0xFFFFFFFF)
    pv = v & ((1 << 51) - 1)
    return (pv & ((1 << 43) - 1)) | ((pv >> 43) << 56)


class Image:
    def __init__(self, path):
        self.path = path
        self.data = open(path, "rb").read()
        d = self.data
        magic, cpu, sub, ftype, ncmds, sizeofcmds = struct.unpack_from("<IiiIII", d, 0)
        if magic != 0xFEEDFACF:
            raise ValueError("not a 64-bit Mach-O: %s" % path)
        self.segments, self.sections = [], []
        self.symtab = self.dysymtab = None
        self.install_name = None
        off = 32
        for _ in range(ncmds):
            cmd, size = struct.unpack_from("<II", d, off)
            if cmd == LC_SEGMENT_64:
                name = d[off + 8:off + 24].rstrip(b"\0").decode()
                vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsect, flags = struct.unpack_from("<QQQQiiII", d, off + 24)
                self.segments.append(dict(name=name, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff,
                                          filesize=filesize, prot=initprot))
                so = off + 72
                for _ in range(nsect):
                    sname = d[so:so + 16].rstrip(b"\0").decode(); segn = d[so + 16:so + 32].rstrip(b"\0").decode()
                    addr, ssize, soff = struct.unpack_from("<QQI", d, so + 32)
                    self.sections.append(dict(name=sname, seg=segn, addr=addr, size=ssize, offset=soff))
                    so += 80
            elif cmd == LC_SYMTAB:
                self.symtab = struct.unpack_from("<IIII", d, off + 8)
            elif cmd == LC_DYSYMTAB:
                self.dysymtab = struct.unpack_from("<18I", d, off + 8)
            elif cmd == LC_ID_DYLIB:
                no = struct.unpack_from("<I", d, off + 8)[0]
                self.install_name = d[off + no:off + size].split(b"\0")[0].decode()
            off += size
        self._syms = None

    # ---- address helpers
    def seg_of(self, va):
        for s in self.segments:
            if s["vmaddr"] <= va < s["vmaddr"] + s["vmsize"]:
                return s
        return None

    def contains(self, va):
        s = self.seg_of(va)
        return s is not None and s["name"] != "__LINKEDIT"

    def read(self, va, n):
        s = self.seg_of(va)
        if s is None:
            raise KeyError(hex(va))
        o = va - s["vmaddr"]
        if o + n > s["filesize"]:
            return (self.data[s["fileoff"] + o:s["fileoff"] + s["filesize"]] + b"\0" * n)[:n]
        return self.data[s["fileoff"] + o:s["fileoff"] + o + n]

    def u32(self, va): return struct.unpack("<I", self.read(va, 4))[0]
    def s32(self, va): return struct.unpack("<i", self.read(va, 4))[0]
    def u64(self, va): return struct.unpack("<Q", self.read(va, 8))[0]
    def ptr(self, va): return decode_ptr(self.u64(va))

    def cstr(self, va):
        s = self.seg_of(va)
        o = s["fileoff"] + va - s["vmaddr"]
        return self.data[o:self.data.index(b"\0", o)].decode("utf-8", "replace")

    def section(self, seg, name):
        for s in self.sections:
            if s["name"] == name and (seg is None or s["seg"] == seg):
                return s
        return None

    # ---- symbols
    def symbols(self):
        """[(name, value, type)] from LC_SYMTAB (local symbols are kept by the extractor)."""
        if self._syms is None:
            symoff, nsyms, stroff, strsize = self.symtab
            out = []
            for i in range(nsyms):
                strx, ntype, nsect, ndesc, value = struct.unpack_from("<IBBHQ", self.data, symoff + 16 * i)
                e = self.data.index(b"\0", stroff + strx)
                out.append((self.data[stroff + strx:e].decode("utf-8", "replace"), value, ntype))
            self._syms = out
        return self._syms

    def symbol_at(self):
        if not hasattr(self, "_symat"):
            self._symat = {}
            for n, v, t in self.symbols():
                if v and (t & 0x0E) == 0x0E and not (t & 0xE0):
                    self._symat.setdefault(v, n)
        return self._symat


# ---------------------------------------------------------------- Objective-C metadata
def method_lists(img, va):
    """Yield method_list_t addresses for ro->baseMethods (plain list or relative list-of-lists)."""
    if va == 0:
        return
    if va & 1:                                   # relative_list_list_t
        base = va & ~1
        entsize, count = img.u32(base), img.u32(base + 4)
        for k in range(count):
            e = base + 8 + k * entsize
            raw = img.u64(e)
            off = raw >> 16
            if off & (1 << 47):
                off -= 1 << 48
            yield e + off
    else:
        yield va


def methods(sp, ml, selbase=None):
    """[(selector, types_va, imp)] for one method_list_t. Cache-optimized relative lists
    (flag 0x40000000) store selector offsets from the shared selector-string base; without that
    base the selector is taken from the IMP's symbol (-[Class sel] / +[Class sel])."""
    flags_ent, count = sp.u32(ml), sp.u32(ml + 4)
    out = []
    ent = flags_ent & 0xFFFC
    for k in range(count):
        e = ml + 8 + k * ent
        if flags_ent & 0x80000000:                # relative (small) method list
            types = e + 4 + sp.s32(e + 4)
            imp = e + 8 + sp.s32(e + 8)
            if flags_ent & 0x40000000 and selbase is not None:
                sel = sp.cstr(selbase + sp.s32(e))
            else:
                nm = sp.symbol(imp) or ""
                sel = nm[nm.index(" ") + 1:-1] if nm[:2] in ("-[", "+[") and " " in nm else None
        else:
            sel, types, imp = sp.cstr(sp.ptr(e)), sp.ptr(e + 8), sp.ptr(e + 16)
        out.append((sel, types, imp))
    return out


def selector_base(sp, ml):
    """Recover the shared selector-string base from a relative list whose IMPs carry symbols:
    base = address of the selector string (in libobjc __OBJC_RO) - stored name offset."""
    objc = sp.index.image_for(sp.index.objc_ro()[0])
    seg = [g for g in objc.segments if g["name"] == "__OBJC_RO"][0]
    blob = objc.data[seg["fileoff"]:seg["fileoff"] + seg["filesize"]]
    flags_ent, count = sp.u32(ml), sp.u32(ml + 4)
    votes = {}
    for k in range(min(count, 16)):
        e = ml + 8 + k * (flags_ent & 0xFFFC)
        nm = sp.symbol(e + 8 + sp.s32(e + 8)) or ""
        if nm[:2] not in ("-[", "+[") or " " not in nm:
            continue
        key = b"\0" + nm[nm.index(" ") + 1:-1].encode() + b"\0"
        i = blob.find(key)
        while i != -1:
            base = seg["vmaddr"] + i + 1 - sp.s32(e)
            votes[base] = votes.get(base, 0) + 1
            i = blob.find(key, i + 1)
    if not votes:
        return None
    base, n = max(votes.items(), key=lambda kv: kv[1])
    return base if n >= 3 else None


def classes(img):
    """[(class_va, name, superclass_va, meta_va, ro_va, meta_ro_va)] from __objc_classlist."""
    cl = img.section(None, "__objc_classlist")
    out = []
    for k in range(cl["size"] // 8):
        c = img.ptr(cl["addr"] + 8 * k)
        isa, sup, data = img.ptr(c), img.ptr(c + 8), img.ptr(c + 32)
        ro = data & 0x00007FFFFFFFFFF8
        name = img.cstr(img.ptr(ro + 0x18))
        mro = img.ptr(isa + 32) & 0x00007FFFFFFFFFF8
        out.append((c, name, sup, isa, ro, mro))
    return out


class Space:
    """Reads any shared-cache address: the primary image first, then whichever extracted image
    covers it (libobjc's __OBJC_RO holds selector strings and preattached method-list arrays)."""
    def __init__(self, img, index=None):
        self.img, self.index = img, index
        self.touched = {img.path}

    def at(self, va):
        if self.img.contains(va):
            return self.img
        im = self.index.image_for(va) if self.index else None
        if im is None:
            raise KeyError("no extracted image covers %#x" % va)
        self.touched.add(im.path)
        return im

    def read(self, va, n): return self.at(va).read(va, n)
    def u32(self, va): return self.at(va).u32(va)
    def s32(self, va): return self.at(va).s32(va)
    def u64(self, va): return self.at(va).u64(va)
    def ptr(self, va): return self.at(va).ptr(va)
    def cstr(self, va): return self.at(va).cstr(va)

    def symbol(self, va):
        return self.at(va).symbol_at().get(va)


class Index:
    """Address -> image lookup over every extracted dylib under a DeviceSupport Symbols root
    (headers only; used to name classes and strings that live in other images)."""
    def __init__(self, root, cache_file=None):
        self.root = root
        self.ranges = []
        import json
        if cache_file and os.path.exists(cache_file):
            self.ranges = [tuple(r) for r in json.load(open(cache_file)) if not r[2].startswith("System/DriverKit")]
        else:
            for dp, dn, fn in os.walk(root):
                if os.path.relpath(dp, root).startswith("System/DriverKit"):
                    continue                     # separate DriverKit cache, overlapping addresses
                for f in fn:
                    p = os.path.join(dp, f)
                    try:
                        with open(p, "rb") as fh:
                            hdr = fh.read(0x8000)
                        if hdr[:4] != b"\xcf\xfa\xed\xfe":
                            continue
                        ncmds = struct.unpack_from("<I", hdr, 16)[0]; off = 32
                        for _ in range(ncmds):
                            cmd, size = struct.unpack_from("<II", hdr, off)
                            if cmd == LC_SEGMENT_64:
                                name = hdr[off + 8:off + 24].rstrip(b"\0").decode()
                                vmaddr, vmsize = struct.unpack_from("<QQ", hdr, off + 24)
                                if name != "__LINKEDIT" and vmsize:
                                    self.ranges.append((vmaddr, vmaddr + vmsize, os.path.relpath(p, root)))
                            off += size
                    except (OSError, struct.error, UnicodeDecodeError):
                        continue
            if cache_file:
                json.dump(self.ranges, open(cache_file, "w"))
        self.ranges.sort()
        self._imgs = {}

    def objc_ro(self):
        for lo, hi, rel in self.ranges:
            if rel.endswith("usr/lib/libobjc.A.dylib") and hi - lo > 0x1000000:
                return lo, hi
        raise KeyError("libobjc __OBJC_RO not found under %s" % self.root)

    def image_for(self, va):
        import bisect
        i = bisect.bisect_right(self.ranges, (va, float("inf"), "")) - 1
        if i >= 0 and self.ranges[i][0] <= va < self.ranges[i][1]:
            rel = self.ranges[i][2]
            if rel not in self._imgs:
                self._imgs[rel] = Image(os.path.join(self.root, rel))
            return self._imgs[rel]
        return None
