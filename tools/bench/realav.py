"""Real AVFoundation for the bench: AVFCapture from an iOS 17.2.1 arm64e device build.

Source: dylibs that Xcode extracts from the device dyld shared cache into
~/Library/Developer/Xcode/iOS DeviceSupport/<device>/Symbols. They keep their shared-cache
vmaddrs, carry no bind/rebase info and are linked against iOS 17 libraries, so they cannot be
loaded by Chomper's dyld model on top of the iOS 14.2.1 rootfs. What this module does instead:

  * maps every segment of AVFoundation (umbrella) and AVFCapture at its original vmaddr,
    byte-for-byte (data segments unrelocated), and lists both images in the dyld image list;
  * reads the cache-optimized Objective-C metadata of the needed AVCapture classes (relative
    method lists, preattached method-list arrays, selector strings in libobjc __OBJC_RO) and
    registers those classes with the rootfs libobjc: real class names and superclass chain,
    real selector names, type encodings and method order, IMPs = the real code addresses;
  * real code is not executed: a code hook over AVFCapture __TEXT logs every entry and returns
    nil, except -[AVCapturePhotoOutput capturePhotoWithSettings:delegate:], which is redirected
    to a bench routine that calls the delegate the way the framework does once a photo is ready.

python3 realav.py --extract <DeviceSupport Symbols root> <overlay dir>
    copies the dylibs the bench reads (AVFoundation, AVFCapture and the images holding their
    shared selector strings / preattached method lists / superclasses) into an overlay tree;
    the bench takes it from $DP_ROOTFS_EXTRA.
"""
import os, sys, struct, shutil
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dscimage as D

AVF = "System/Library/Frameworks/AVFoundation.framework/AVFoundation"
AVFC = "System/Library/PrivateFrameworks/AVFCapture.framework/AVFCapture"
MONITORED = ["AVCaptureSession", "AVCaptureVideoPreviewLayer", "AVCaptureStillImageOutput",
             "AVCapturePhotoOutput", "AVCaptureVideoDataOutput", "AVCaptureMetadataOutput"]
HELPERS = ["AVCapturePhoto", "AVCapturePhotoSettings"]
CAPTURE_SEL = "capturePhotoWithSettings:delegate:"


def overlay_root():
    r = os.environ.get("DP_ROOTFS_EXTRA")
    if not r or not os.path.exists(os.path.join(r, AVFC)):
        raise RuntimeError("real-AVFoundation scenarios need DP_ROOTFS_EXTRA=<overlay with %s> "
                           "(build it with: python3 tools/bench/realav.py --extract <Symbols root> <overlay>)" % AVFC)
    return r


def read_classes(root, names, index_cache=None):
    """Class metadata for `names` plus their superclass chain inside AVFCapture.
    Returns (classes, stats, touched_paths). classes: ordered list of dicts (superclass first)."""
    img = D.Image(os.path.join(root, AVFC))
    sp = D.Space(img, D.Index(root, index_cache))
    allc = {n: (c, s, m, ro, mro) for c, n, s, m, ro, mro in D.classes(img)}
    byva = {v[0]: n for n, v in allc.items()}
    selbase = None
    order, seen = [], set()

    def visit(n):
        if n in seen:
            return
        seen.add(n)
        sup = allc[n][1]
        if sup in byva:
            visit(byva[sup])
        order.append(n)
    for n in names:
        visit(n)
    out, stats = [], {"foreign_methods": 0, "unnamed": 0}
    for n in order:
        c, sup, meta, ro, mro = allc[n]
        if sup in byva:
            sname, simage = byva[sup], AVFC
        else:
            sym = sp.symbol(sup) or ""
            sname = sym.replace("_OBJC_CLASS_$_", "") if sym.startswith("_OBJC_CLASS_$_") else None
            simage = sp.at(sup).install_name.lstrip("/")
        ent = {"name": n, "va": c, "super": sname, "super_image": simage,
               "instance_size": img.u32(ro + 8), "inst": [], "meta": [], "foreign": []}
        for kind, r in (("inst", ro), ("meta", mro)):
            have = set()
            for ml in D.method_lists(sp, img.ptr(r + 0x20)):
                if selbase is None and sp.u32(ml) & 0x40000000:
                    selbase = D.selector_base(sp, ml)
                for sel, types, imp in D.methods(sp, ml, selbase):
                    if sel is None:
                        stats["unnamed"] += 1
                        continue
                    if not img.contains(imp):          # category from an image the app does not load
                        stats["foreign_methods"] += 1
                        ent["foreign"].append((kind, sel, sp.at(imp).install_name))
                        continue
                    if sel in have:
                        continue
                    have.add(sel)
                    ent[kind].append((sel, sp.cstr(types), imp))
        out.append(ent)
    stats["selector_base"] = hex(selbase) if selbase else None
    return out, stats, sp.touched


def extract(src_root, dst_root):
    """Copy the dylibs the bench reads into an overlay tree (same relative paths)."""
    cache = os.path.join(dst_root, ".dsc_index_src.json")
    os.makedirs(dst_root, exist_ok=True)
    _, stats, touched = read_classes(src_root, MONITORED + HELPERS, cache)
    os.remove(cache)
    need = set(touched) | {os.path.join(src_root, AVF), os.path.join(src_root, AVFC)}
    for p in sorted(need):
        rel = os.path.relpath(p, src_root)
        d = os.path.join(dst_root, rel)
        os.makedirs(os.path.dirname(d), exist_ok=True)
        shutil.copy2(p, d)
        print("%10d  %s" % (os.path.getsize(d), rel))
    print("selector base", stats["selector_base"])


# ---------------------------------------------------------------- bench side
class Mapped:
    """Maps the two images and answers image-list / dladdr questions for the bench."""
    def __init__(self, b):
        self.b = b; self.emu = b.emu
        self.root = overlay_root()
        self.images = {}            # rel path -> (Image, header vmaddr)
        self.pages = set()
        for rel in (AVF, AVFC):
            self._map(rel)

    def _ensure(self, lo, hi):
        uc = self.emu.uc
        p0, p1 = lo & ~0xFFF, (hi + 0xFFF) & ~0xFFF
        run = None
        for p in range(p0, p1, 0x1000):
            if p in self.pages:
                continue
            self.pages.add(p)
            if run and run[1] == p:
                run[1] = p + 0x1000
            else:
                if run: uc.mem_map(run[0], run[1] - run[0])
                run = [p, p + 0x1000]
        if run: uc.mem_map(run[0], run[1] - run[0])

    def _map(self, rel):
        img = D.Image(os.path.join(self.root, rel))
        hdr = None
        for s in img.segments:
            va = s["vmaddr"]
            if s["name"] == "__LINKEDIT":
                # every extracted image claims the same __LINKEDIT vmaddr; give each its own
                va = self._linkedit_slot(img, s)
            self._ensure(va, va + s["vmsize"])
            self.emu.uc.mem_write(va, img.data[s["fileoff"]:s["fileoff"] + s["filesize"]])
            if s["name"] == "__TEXT":
                hdr = va
        self.images[rel] = (img, hdr)

    def _linkedit_slot(self, img, s):
        base = 0x2F0000000 + 0x1000000 * len(self.images)
        # patch this image's in-memory LC_SEGMENT_64 __LINKEDIT vmaddr to the new slot
        off = 32
        for _ in range(struct.unpack_from("<I", img.data, 16)[0]):
            cmd, size = struct.unpack_from("<II", img.data, off)
            if cmd == D.LC_SEGMENT_64 and img.data[off + 8:off + 24].rstrip(b"\0") == b"__LINKEDIT":
                img.linkedit_patch = (off + 24, base)
            off += size
        return base

    def finish_headers(self):
        for rel, (img, hdr) in self.images.items():
            if getattr(img, "linkedit_patch", None):
                o, va = img.linkedit_patch
                self.emu.uc.mem_write(hdr + o, struct.pack("<Q", va))

    def image_list(self):
        self.finish_headers()
        return [(hdr, "/" + rel, 0) for rel, (img, hdr) in self.images.items()]

    def text_range(self, rel=AVFC):
        img, hdr = self.images[rel]
        s = [g for g in img.segments if g["name"] == "__TEXT"][0]
        return s["vmaddr"], s["vmaddr"] + s["vmsize"]

    def owner(self, addr):
        for rel, (img, hdr) in self.images.items():
            if img.contains(addr):
                return "/" + rel, hdr
        return None


class RealAV:
    """Drop-in for fakes.AVFake backed by the real AVFCapture classes."""
    def __init__(self, b):
        import fakes
        self.fk = fakes.AVFake(b)          # objc helpers (sel / class creation / swizzle)
        self.b = b; self.emu = b.emu
        self.cs, self.sel = self.fk.cs, self.fk.sel
        self.imps = {}
        self.entries = []

    # the fake's helpers work on any registered class
    def swizzle(self, cls, sel): return self.fk.swizzle(cls, sel)
    def current_imp(self, cls, sel): return self.fk.current_imp(cls, sel)

    def _objc_class(self, name, image):
        e = self.emu
        c = e.call_symbol("_objc_getClass", self.cs(name))
        if not c and image:
            path = os.path.join(self.b.root_path, image)
            if os.path.exists(path):
                try:
                    e.ios_os.dlopen("/" + image)
                except Exception as ex:
                    self.b.ev("realav_note", what="dlopen %s failed: %r" % (image, ex))
                c = e.call_symbol("_objc_getClass", self.cs(name))
        return c

    def install(self):
        import fakes
        b, e = self.b, self.emu
        m = b.realav
        # Environment stub: CALayer's +resolveInstanceMethod: (CAObject_resolveInstanceMethod) walks
        # class_copyPropertyList up to CALayer, whose property array is unreadable in the emulated
        # iOS 14.2.1 libobjc (crashes with the runtime lock held). Asked for a selector CALayer
        # subclasses do not have (E10 probes -[AVCaptureVideoPreviewLayer step:]) it answers NO on a
        # device; the stub answers NO without the walk.
        b.intercept("_CAObject_resolveInstanceMethod", lambda *a: 0)
        classes, stats, _ = read_classes(m.root, MONITORED + HELPERS)
        nmeth = 0
        for ent in classes:
            sup = self._objc_class(ent["super"], ent["super_image"]) if ent["super_image"] != AVFC else \
                e.call_symbol("_objc_getClass", self.cs(ent["super"]))
            note = None
            if not sup:
                sup = e.call_symbol("_objc_getClass", self.cs("NSObject")); note = "superclass %s unavailable -> NSObject" % ent["super"]
            c = e.call_symbol("_objc_allocateClassPair", sup, self.cs(ent["name"]), 0)
            meta = e.call_symbol("_object_getClass", c)
            for kind, tgt in (("inst", c), ("meta", meta)):
                for sel, types, imp in ent[kind]:
                    e.call_symbol("_class_addMethod", tgt, self.sel(sel), imp, self.cs(types))
                    if kind == "inst":
                        self.imps[(ent["name"], sel)] = imp
                    nmeth += 1
            e.call_symbol("_objc_registerClassPair", c)
            ent["ptr"] = c
            b.ev("realav_class", name=ent["name"], super=ent["super"], inst=len(ent["inst"]), cls=len(ent["meta"]),
                 foreign=len(ent["foreign"]), **({"note": note} if note else {}))
        self.entries = classes
        self.by_name = {x["name"]: x for x in classes}
        # bench-side pieces: delegate, photo subclass, capture redirect
        self.capture_tramp = fakes.code(e, fakes.CAPTURE_IMP)
        e.write_u64(self.capture_tramp + 0x30, self.sel("captureOutput:didFinishProcessingPhoto:error:"))
        e.write_u64(self.capture_tramp + 0x40, e.find_symbol("_objc_msgSend").address)
        self.filedata_imp = fakes.code(e, [0x58000040, 0xD65F03C0])
        photo_super = self.by_name["AVCapturePhoto"]["ptr"]
        pc = e.call_symbol("_objc_allocateClassPair", photo_super, self.cs("BenchAVCapturePhoto"), 0)
        e.call_symbol("_class_addMethod", pc, self.sel("fileDataRepresentation"), self.filedata_imp, self.cs("@16@0:8"))
        e.call_symbol("_objc_registerClassPair", pc)
        self.photo_cls = pc
        def delegate_cb():
            b.ev("photo_delegate_called", photo=hex(e.get_arg(3)))
            return 0
        self.delegate_cls = self.fk.mkclass("BenchPhotoDelegate", [
            ("captureOutput:didFinishProcessingPhoto:error:", b.pyfunc("delegate_cb", delegate_cb), "v@:@@@")])
        self._guard()
        b.ev("avfoundation", classes=len(classes), methods=nmeth, foreign_skipped=stats["foreign_methods"],
             unnamed=stats["unnamed"], selector_base=stats["selector_base"],
             note="real AVFCapture (iOS 17.2.1 arm64e) classes registered")

    def _guard(self):
        """Real AVFCapture code is mapped but never run: entries return nil (logged), except the
        original capturePhotoWithSettings:delegate:, redirected to the bench delivery routine."""
        from unicorn import UC_HOOK_CODE
        from unicorn.arm64_const import UC_ARM64_REG_PC, UC_ARM64_REG_LR, UC_ARM64_REG_X0
        b, e = self.b, self.emu
        lo, hi = b.realav.text_range()
        cap = self.imps[("AVCapturePhotoOutput", CAPTURE_SEL)]
        img = b.realav.images[AVFC][0]
        symat = img.symbol_at()
        self.entered = {}
        def cb(uc, addr, size, ud):
            if addr == cap:
                b.ev("realav_capture_redirect", at=hex(addr), delegate=hex(uc.reg_read(UC_ARM64_REG_X0 + 3)))
                uc.reg_write(UC_ARM64_REG_PC, self.capture_tramp)
                return
            name = symat.get(addr, hex(addr))
            self.entered[name] = self.entered.get(name, 0) + 1
            if self.entered[name] == 1:
                b.ev("realav_code_entry", fn=name, lr=b.sym(uc.reg_read(UC_ARM64_REG_LR)))
            uc.reg_write(UC_ARM64_REG_X0, 0)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))
        e.uc.hook_add(UC_HOOK_CODE, cb, begin=lo, end=hi - 1)

    def new(self, name_or_ptr):
        e = self.emu
        c = name_or_ptr if isinstance(name_or_ptr, int) else self.by_name[name_or_ptr]["ptr"]
        size = self.by_name[name_or_ptr]["instance_size"] if isinstance(name_or_ptr, str) else 0
        return e.call_symbol("_class_createInstance", c, size)

    def capture_photo(self, jpeg):
        """[<real AVCapturePhotoOutput instance> capturePhotoWithSettings:<real AVCapturePhotoSettings
        instance> delegate:<BenchPhotoDelegate>]; the original IMP is redirected to deliver a
        BenchAVCapturePhoto (subclass of the real AVCapturePhoto) carrying `jpeg`."""
        e = self.emu
        p = e.call_symbol("_malloc", len(jpeg)); e.write_bytes(p, jpeg)
        nsdata_cls = e.call_symbol("_objc_getClass", self.cs("NSData"))
        data = e.call_symbol("_objc_msgSend", nsdata_cls, self.sel("dataWithBytes:length:"), p, len(jpeg))
        e.write_u64(self.filedata_imp + 8, data)
        photo = e.call_symbol("_class_createInstance", self.photo_cls, self.by_name["AVCapturePhoto"]["instance_size"])
        e.write_u64(self.capture_tramp + 0x38, photo)
        out = self.new("AVCapturePhotoOutput")
        settings = self.new("AVCapturePhotoSettings")
        dlg = self.fk.new(self.delegate_cls)
        return e.call_symbol("_objc_msgSend", out, self.sel(CAPTURE_SEL), settings, dlg)


def dump_snapshot(b):
    """Log what InitFunc_1's AVCapture snapshot table (0x1BF810, 6 x {name, class, methods}) holds."""
    e, B = b.emu, b.B
    rows = []
    for i in range(6):
        cn, cp, tab = (e.read_u64(B + 0x1BF810 + 24 * i + k) for k in (0, 8, 16))
        if not cn:
            continue
        name = e.read_string(cn)
        ms, p = [], tab
        while p and e.read_u64(p):
            sel = e.read_string(e.read_u64(p))
            imp, selp = e.read_u64(p + 16), e.read_u64(p + 24)
            owner = b.realav.owner(imp) if getattr(b, "realav", None) else None
            ms.append("%d %s%s -> %s" % (e.read_u32(p + 8), "+" if e.read_u8(p + 12) else "-", sel,
                                         "nil" if not imp else (owner[0].rsplit("/", 1)[-1] if owner else b.sym(imp))))
            p += 32
        rows.append({"class": name, "class_ptr": hex(cp), "methods": ms})
        b.ev("av_snapshot", **rows[-1])
    return rows


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--extract":
        extract(sys.argv[2], sys.argv[3])
    else:
        print(__doc__)
