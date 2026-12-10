"""Fake platform pieces for the bench: AVFoundation classes, IOKit registry, bundle resources."""
import os, struct

HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- AVFoundation (not in the iOS 14 rootfs)
AV_CLASSES = {
    "AVCaptureSession": ["startRunning", "stopRunning", "addInput:", "addOutput:"],
    "AVCaptureVideoPreviewLayer": ["addSublayer:", "step:"],
    "AVCaptureStillImageOutput": ["captureStillImageAsynchronouslyFromConnection:completionHandler:",
                                  "jpegStillImageNSDataRepresentation:"],
    "AVCapturePhotoOutput": ["capturePhotoWithSettings:delegate:",
                             "JPEGPhotoDataRepresentationForJPEGSampleBuffer:previewPhotoSampleBuffer:",
                             "captureOutput:didFinishProcessingPhotoSampleBuffer:previewPhotoSampleBuffer:resolvedSettings:bracketSettings:error:",
                             "captureOutput:didFinishProcessingRawPhotoSampleBuffer:previewPhotoSampleBuffer:resolvedSettings:bracketSettings:error:",
                             "captureOutput:didFinishProcessingPhoto:error:"],
    "AVCaptureVideoDataOutput": ["setSampleBufferDelegate:queue:", "captureOutput:didOutputSampleBuffer:fromConnection:"],
    "AVCaptureMetadataOutput": ["setMetadataObjectsDelegate:queue:", "captureOutput:didOutputMetadataObjects:fromConnection:"],
}
PROLOGUE_IMP = [0xA9BF7BFD, 0x910003FD, 0xD2800000, 0xA8C17BFD, 0xD65F03C0]   # stp/mov/mov x0,#0/ldp/ret
# original -[AVCapturePhotoOutput capturePhotoWithSettings:delegate:]: calls
# [delegate captureOutput:self didFinishProcessingPhoto:<photo> error:nil]
CAPTURE_IMP = [0xA9BF7BFD, 0x910003FD, 0xAA0003E2, 0xAA0303E0, 0x58000101, 0x58000123, 0xD2800004,
               0x58000130, 0xD63F0200, 0xA8C17BFD, 0xD65F03C0, 0xD503201F]


def code(emu, words, extra=0):
    a = emu.create_buffer(0x80)
    emu.write_bytes(a, b"\0" * 0x80)
    emu.write_bytes(a, b"".join(struct.pack("<I", w) for w in words))
    return a


class AVFake:
    def __init__(self, b):
        self.b = b; e = self.emu = b.emu
        self.imps = {}
        self.cs = lambda s: e.create_string(s)
        self.sel = lambda s: e.call_symbol("_sel_registerName", self.cs(s))
        self.nso = e.call_symbol("_objc_getClass", self.cs("NSObject"))

    def mkclass(self, name, methods):
        e = self.emu
        c = e.call_symbol("_objc_allocateClassPair", self.nso, self.cs(name), 0)
        for sel, imp, types in methods:
            e.call_symbol("_class_addMethod", c, self.sel(sel), imp, self.cs(types))
        e.call_symbol("_objc_registerClassPair", c)
        return c

    def install(self):
        e = self.emu
        self.capture_imp = code(e, CAPTURE_IMP)
        e.write_u64(self.capture_imp + 0x30, self.sel("captureOutput:didFinishProcessingPhoto:error:"))
        e.write_u64(self.capture_imp + 0x40, e.find_symbol("_objc_msgSend").address)
        for cls, sels in AV_CLASSES.items():
            ms = []
            for s in sels:
                imp = self.capture_imp if (cls, s) == ("AVCapturePhotoOutput", "capturePhotoWithSettings:delegate:") else code(e, PROLOGUE_IMP)
                self.imps[(cls, s)] = imp
                ms.append((s, imp, "v@:" + "@" * s.count(":")))
            self.mkclass(cls, ms)
        # photo + delegate helper classes
        self.filedata_imp = code(e, [0x58000040, 0xD65F03C0])          # ldr x0,#8 ; ret ; .quad NSData*
        self.photo_cls = self.mkclass("BenchAVCapturePhoto", [("fileDataRepresentation", self.filedata_imp, "@@:")])
        b = self.b
        def delegate_cb():
            b.ev("photo_delegate_called", photo=hex(e.get_arg(3)))
            return 0
        self.delegate_cls = self.mkclass("BenchPhotoDelegate", [
            ("captureOutput:didFinishProcessingPhoto:error:", b.pyfunc("delegate_cb", delegate_cb), "v@:@@@")])
        b.ev("avfoundation", classes=len(AV_CLASSES), note="fake AV classes registered")

    def new(self, cls_ptr):
        return self.emu.call_symbol("_objc_msgSend", cls_ptr, self.sel("new"))

    def capture_photo(self, jpeg):
        """[[AVCapturePhotoOutput new] capturePhotoWithSettings:nil delegate:[BenchPhotoDelegate new]]"""
        e = self.emu
        p = e.call_symbol("_malloc", len(jpeg)); e.write_bytes(p, jpeg)
        nsdata_cls = e.call_symbol("_objc_getClass", self.cs("NSData"))
        data = e.call_symbol("_objc_msgSend", nsdata_cls, self.sel("dataWithBytes:length:"), p, len(jpeg))
        e.write_u64(self.filedata_imp + 8, data)
        photo = self.new(self.photo_cls)
        e.write_u64(self.capture_imp + 0x38, photo)
        out = self.new(e.call_symbol("_objc_getClass", self.cs("AVCapturePhotoOutput")))
        dlg = self.new(self.delegate_cls)
        return e.call_symbol("_objc_msgSend", out, self.sel("capturePhotoWithSettings:delegate:"), 0, dlg)

    def swizzle(self, cls, sel):
        e = self.emu
        c = e.call_symbol("_objc_getClass", self.cs(cls))
        m = e.call_symbol("_class_getInstanceMethod", c, self.sel(sel))
        new = code(e, PROLOGUE_IMP)
        old = e.call_symbol("_method_setImplementation", m, new)
        self.b.ev("inject", what="method_setImplementation -[%s %s]" % (cls, sel), old=hex(old), new=hex(new))

    def current_imp(self, cls, sel):
        e = self.emu
        c = e.call_symbol("_objc_getClass", self.cs(cls))
        m = e.call_symbol("_class_getInstanceMethod", c, self.sel(sel))
        return e.call_symbol("_method_getImplementation", m)


def jpeg(icc=None, segments=None, soi=True):
    out = b"\xFF\xD8" if soi else b"\x89PNG\r\n\x1a\n"
    out += b"\xFF\xE0" + struct.pack(">H", 16) + b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"
    if icc is not None:
        chunks = [icc[i:i + 65519] for i in range(0, len(icc), 65519)] or [b""]
        for i, ch in enumerate(chunks):
            body = b"ICC_PROFILE\0" + bytes([i + 1, len(chunks)]) + ch
            out += b"\xFF\xE2" + struct.pack(">H", len(body) + 2) + body
    for s in segments or []:
        out += s
    # minimal DQT/SOF0/DHT/SOS + 1 byte scan + EOI
    out += b"\xFF\xDB\x00\x43\x00" + bytes(range(1, 65))
    out += b"\xFF\xC0\x00\x0B\x08\x00\x08\x00\x08\x01\x01\x11\x00"
    out += b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00" + b"\x00" * 8 + b"\xFF\xD9"
    return out


def display_p3():
    return open(os.path.join(HERE, "cache", "DisplayP3.icc"), "rb").read()


# ---------------------------------------------------------------- IOKit registry (IOService plane)
class IOReg:
    """Fake IOService registry for rasp_env_collect_iokit_regids / rasp_check_vm_iokit_registry."""
    def __init__(self, b, tree):
        self.b = b; self.emu = b.emu
        self.objs = {}; self.iters = {}; self.next_h = 0x7001
        self.calls = {}
        self.root = self._add(tree)

    def _add(self, node):
        cls, name, rid, kids = node
        h = self.next_h; self.next_h += 1
        self.objs[h] = {"cls": cls, "name": name, "id": rid, "kids": [self._add(k) for k in kids]}
        return h

    def note(self, n):
        self.calls[n] = self.calls.get(n, 0) + 1

    def hooks(self):
        e = self.emu
        def a(i): return e.get_arg(i)
        def master(b):
            self.note("IOMasterPort")
            if a(1): e.write_u32(a(1), 0x2B03)
            return 0
        def root(b): self.note("IORegistryGetRootEntry"); return self.root
        def child_it(b):
            self.note("IORegistryEntryGetChildIterator")
            o = self.objs.get(a(0)); it = self.next_h; self.next_h += 1
            self.iters[it] = list(o["kids"]) if o else []
            if a(2): e.write_u32(a(2), it)
            return 0
        def it_next(b):
            self.note("IOIteratorNext")
            lst = self.iters.get(a(0))
            return lst.pop(0) if lst else 0
        def get_class(b):
            self.note("IOObjectGetClass")
            o = self.objs.get(a(0))
            if not o: return 0xE00002C2
            e.write_bytes(a(1), o["cls"].encode() + b"\0"); return 0
        def get_name(b):
            self.note("IORegistryEntryGetName")
            o = self.objs.get(a(0))
            if not o: return 0xE00002C2
            e.write_bytes(a(1), o["name"].encode() + b"\0"); return 0
        def get_id(b):
            self.note("IORegistryEntryGetRegistryEntryID")
            o = self.objs.get(a(0))
            if not o: return 0xE00002C2
            e.write_u64(a(1), o["id"]); return 0
        def conforms(b):
            self.note("IOObjectConformsTo")
            o = self.objs.get(a(0))
            return int(bool(o) and o["cls"] == e.read_string(a(1)))
        def release(b): return 0
        def reset(b): self.note("IOIteratorReset"); return 0
        return {"IOMasterPort": master, "IORegistryGetRootEntry": root,
                "IORegistryEntryGetChildIterator": child_it, "IOIteratorNext": it_next,
                "IOObjectGetClass": get_class, "IORegistryEntryGetName": get_name,
                "IORegistryEntryGetRegistryEntryID": get_id, "IOObjectConformsTo": conforms,
                "IOObjectRelease": release, "IOIteratorReset": reset}


def ioreg_tree(wlan_gap=-80, uc_gap=2, rd_uc_gap=2, reorder=False, outlier=False, uc_offset=0x400, kernel_extra=()):
    """IOService plane. Boot-time services get low registry IDs; user clients (created by the app) are
    allocated later, monotonically, in small steps."""
    BASE = 0x100000100
    UC = BASE + uc_offset          # user clients opened by boot-time daemons: shortly after the services
    k = [0]
    def uc(cls, n, step):
        out = []
        for i in range(n):
            out.append((cls, cls, UC + k[0], [])); k[0] += step
        return out
    rd = uc("RootDomainUserClient", 10, rd_uc_gap)
    if reorder:   # IOSurface clients opened before the HID clients (daemons restarted in a different order)
        surf = uc("IOSurfaceRootUserClient", 10, uc_gap); hid = uc("IOHIDEventServiceUserClient", 10, uc_gap)
    else:
        hid = uc("IOHIDEventServiceUserClient", 10, uc_gap); surf = uc("IOSurfaceRootUserClient", 10, uc_gap)
    dk_outlier = 5000
    pci = BASE + 0x4000         # DriverKit area, clear of the user-client IDs
    wlan = pci - wlan_gap       # metric = ID(IOPCIDevice "wlan") - ID(IOUserServer "bcmwlan"); > 199 is the anomaly
    bcm = pci
    tree = ("IORegistryEntry", "Root", BASE, [
        ("IOPlatformExpertDevice", "J96AP", BASE + 1, [
            ("IOPMrootDomain", "IOPMrootDomain", BASE + 0x10, rd),
            ("IOPlatformDevice", "arm-io", BASE + 0x20, [
                ("AppleSPUHIDDriver", "AppleSPUHIDDriver", BASE + 0x40, [
                    ("IOHIDEventService", "IOHIDEventService", BASE + 0x41, hid)]),
                ("IOSurfaceRoot", "IOSurfaceRoot", BASE + 0x60, surf),
                ("IOPCIDevice", "wlan", bcm, []),          # sub_1FD50 matches IOPCIDevice name "wlan"
                ("IOUserServer", "bcmwlan", wlan, [        # ... and IOUserServer name "bcmwlan"
                    ("IOUserService", "AppleBCMWLANCore", wlan + 1, []),
                    ("IOUserNetwork", "en0", wlan + 2, []),
                    ("IO80211Controller", "AppleBCMWLANCore", wlan + 3, []),
                ] + [("IOUserService", "AppleBCMWLANService%d" % i, wlan + 10 + 2 * i + (dk_outlier if (outlier and i == 7) else 0), [])
                     for i in range(8)]),
                ("IOSkywalkLegacyEthernetInterface", "en0", wlan + 4, []),
                ("AppleUserHIDEvent", "AppleUserHIDEventDriver", BASE + 0x80, []),
            ] + [("AppleARMIODevice", "kext-nub%d" % i, BASE + off, [])   # extra plain kernel services
                 for i, off in enumerate(kernel_extra)]),
        ]),
    ])
    return tree


# ---------------------------------------------------------------- bundle resources (INT-04)
RESOURCES = {
    "Info.plist": b"<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>CFBundleIdentifier</key><string>com.revolut.revolut</string></dict></plist>",
    "Assets.car": b"BOMStore" + bytes(range(256)) * 4,
    "config.json": b'{"env":"prod","features":[1,2,3]}',
    "logo.png": b"\x89PNG\r\n\x1a\n" + b"\0" * 64,
    "_CodeSignature/CodeResources": b"<plist><dict><key>files</key><dict/></dict></plist>",
    "en.lproj/Localizable.strings": b'"hello" = "Hello";',
    "Frameworks/ios_runtime.framework/Info.plist": b"<plist/>",
}


def populate_bundle(app_dir):
    for rel, data in RESOURCES.items():
        p = os.path.join(app_dir, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data)
