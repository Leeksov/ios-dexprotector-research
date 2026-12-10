"""Scenario definitions: each scenario mutates a clean, stock-iPhone (iOS 14.2.1 rootfs) environment."""
import os as _os, sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))
import dpenv as _dpenv, dpbuild as _dpbuild
_BI = _dpbuild.for_binary(_dpenv.BIN) if _os.path.exists(_dpenv.BIN) else _dpbuild.load()

JB01_FILES = ["/System/Library/LaunchDaemons/com.saurik.Cydia.Startup.plist", "/private/var/tmp/cydia.log",
              "/Applications/RockApp.app", "/var/log/syslog", "/System/Library/LaunchDaemons/com.ikey.bbot.plist",
              "/Applications/MxTube.app", "/Applications/blackra1n.app", "/Applications/Cydia.app",
              "/Applications/IntelliScreen.app", "/Applications/Icy.app", "/Applications/FakeCarrier.app",
              "/Library/MobileSubstrate/MobileSubstrate.dylib", "/Applications/WinterBoard.app", "/Applications/SBSetttings.app"]
JB02_DIRS = ["/private/var/mobileLibrary/SBSettingsThemes/", "/private/var/lib/cydia/", "/var/lib/cydia/", "/usr/libexec/cydia/",
             "/private/var/lib/apt/", "/var/cache/apt/", "/private/var/stash/", "/var/lib/apt/"]
JB03_LINKS = ["/Applications", "/var/stash/usr/libexec", "/var/stash/usr/arm-apple-darwin9", "/var/stash/Library/Ringtones",
              "/var/stash/usr/share", "/var/stash/usr/include", "/var/stash/Library/Wallpaper"]
APTICKET = "/private/var/hardware/FactoryData/System/Library/Caches/apticket.der"
DOBBY = ["DobbySymbolResolver", "DobbyImportTableReplace", "DobbyHook", "DobbyCodePatch", "DobbyInstrument", "DobbyDestroy", "DobbyGetVersion"]
SNAP = "com.apple.os.update-8F31C2D7A5B44A1F9B0C6E2D4A7F3B1C9E8D5A6B7C4D3E2F1A0B9C8D7E6F5A4B@/dev/disk0s1s1"


class Env:
    def __init__(self):
        self.present = set()                     # virtual paths that exist
        self.absent = set(JB01_FILES + [p.rstrip("/") for p in JB02_DIRS] + ["/var/jb", "/private/var/jb"] + JB03_LINKS[1:])
        # apticket.der is denied by the app sandbox on stock devices (accessible only on Apple VMs) -> absent
        self.absent.add(APTICKET)
        self.symlinks = set()
        self.home = None
        self.cryptid = 1                         # App Store FairPlay-encrypted main executable
        self.get_task_allow = False
        self.brk_notifier = False
        self.cs_debugged = False
        self.p_traced = False
        self.hw_bp = None                        # None | "bcr" | "wcr"
        self.bundle_root_owned = False
        self.dobby_syms = set()
        self.no_metal = False
        self.tweak_timing = False
        self.injected_thread = False
        self.allow_socket = False
        self.bind_ok = False
        self.sysctl = {"hw.platform": "t8101"}   # extra sysctlbyname values (libc + raw 274)
        self.name2oid = {                        # sysctl {0,3} name->oid
            # OID_AUTO numbers in AMFI registration order; found empirically to satisfy JB-12 (ret 0)
            "security.mac.amfi.developer_mode_status": [9, 106, 128],
            "security.mac.amfi.developer_mode_resolved": [9, 106, 129],
            "security.mac.amfi.launch_env_logging": [9, 106, 127],
            "security.mac.amfi.launch_constraints_enforced": [9, 106, 126],
        }
        self.root_fstype = "apfs"
        self.root_from = SNAP
        self.extra_root_mounts = 0
        self.dlsym_hooks = {}
        self.ios_ver = (14, 2, 1)                # rootfs is iOS 14.2.1 (kern.osversion 18B121)
        self.osversion_post_boot = None          # kern.osversion seen by the RASP after bootstrap
        self.preboot = None                      # {"hash":..,"nlink":..} -> adds a /private/preboot/<hash> backed mount
        self.memsig = None
        self.ioreg = {}                          # kwargs for fakes.ioreg_tree (normal registry by default)
        self.lstat_fail_fill = set()
        self.pre_objc = []
        self.net_trace = False
        self.net_mode = 2
        self.dladdr_inline = False
        self.pre_init, self.pre_ticks, self.post_ticks, self.post_instrument = [], [], [], []
        self._extra_images = []
        self.real_av = False                     # real AVFCapture classes (realav.py) instead of fakes.AVFake

    def mount_table(self):
        ROOTFS, RDONLY, LOCAL = 0x4000, 0x1, 0x1000
        m = [(self.root_fstype, "/", self.root_from, ROOTFS | RDONLY | LOCAL),
             ("devfs", "/dev", "devfs", 0x10),
             ("apfs", "/private/var", "/dev/disk0s1s2", LOCAL),
             ("apfs", "/private/var/wireless/baseband_data", "/dev/disk0s1s3", LOCAL),
             ("apfs", "/private/var/hardware", "/dev/disk0s1s4", LOCAL),
             ("apfs", "/private/preboot", "/dev/disk0s1s5", LOCAL | RDONLY)]
        if self.preboot:
            m.append(("apfs", "/private/preboot/" + self.preboot["hash"] + "/cryptex1/current", "/private/preboot/" + self.preboot["hash"] + "/cryptex1/current/os.dmg", LOCAL | RDONLY))
        for i in range(self.extra_root_mounts):
            m.append(("bindfs", "/", "/private/var/jb/overlay%d" % i, 0))
        return m

    def extra_images(self, bench):
        return [f(bench) for f in self._extra_images]


def S(desc):
    def deco(f):
        SCENARIOS[f.__name__.replace("sc_", "")] = {"desc": desc, "setup": f}
        return f
    return deco

SCENARIOS = {}

@S("stock App-Store device, no artefacts")
def sc_clean(e): pass

# ---------------- jailbreak
@S("JB-01: Cydia/Substrate files visible to raw access(2)")
def sc_jb_files(e):
    for p in ("/Applications/Cydia.app", "/Library/MobileSubstrate/MobileSubstrate.dylib"):
        e.present.add(p); e.absent.discard(p)

@S("JB-02: apt/cydia dirs visible to raw access(2)")
def sc_jb_dirs(e):
    for p in ("/private/var/lib/apt", "/var/lib/cydia"):
        e.present.add(p); e.absent.discard(p)

@S("JB-03: /Applications is a symlink (lstat)")
def sc_jb_symlink(e):
    e.symlinks.add("/Applications")

@S("JB-08: rootless /var/jb exists")
def sc_jb_var_jb(e):
    e.present.add("/var/jb"); e.absent.discard("/var/jb")

@S("JB-04 (+JB-06): rootfs mounted from /dev/md0")
def sc_jb_mount_md0(e):
    e.root_from = "/dev/md0"

@S("JB-05: rootfs type is not apfs (hfs)")
def sc_jb_rootfs_hfs(e):
    e.root_fstype = "hfs"

@S("JB-06: rootfs is not the sealed os.update snapshot (rw-remount, /dev/disk0s1s1)")
def sc_jb_rootfs_nosnap(e):
    e.root_from = "/dev/disk0s1s1"

@S("JB-07: second (bind) mount on /")
def sc_jb_multi_root(e):
    e.extra_root_mounts = 1

@S("JB-13: bundle dir owned by root (TrollStore / /Applications install)")
def sc_jb_bundle_root(e):
    e.bundle_root_owned = True

@S("JB-12/DEV-03: launch_constraints_enforced sysctl hidden (ENOENT) on an iOS 16.4 build (check needs '2x' osversion)")
def sc_jb_amfi_oid(e):
    e.name2oid.pop("security.mac.amfi.launch_constraints_enforced", None)
    e.ios_ver = (16, 4, 0); e.osversion_post_boot = "20E247"

@S("JB-15: lh:/cy: bootstrap_look_up 3.3x slower (tweak injector timing)")
def sc_jb_tweak_timing(e):
    e.tweak_timing = True

@S("JB-10: launchd jbserver answers root-path (Dopamine)")
def sc_jb_jbserver(e):
    def get_string(b):
        k = b.emu.read_string(b.emu.get_arg(1)) if b.emu.get_arg(1) else ""
        b.ev("xpc", call="xpc_dictionary_get_string", key=k)
        return b.emu.create_const_string("/private/preboot/ABCDEF/jb-XYZ/procursus") if k == "root-path" else 0
    def routine(b):
        if b.emu.get_arg(2): b.emu.write_u64(b.emu.get_arg(2), b.mk_stub("xpc_reply_obj", data=True))
        b.ev("xpc", call="xpc_pipe_routine_with_flags"); return 0
    e.dlsym_hooks["xpc_dictionary_get_string"] = get_string
    e.dlsym_hooks["xpc_pipe_routine_with_flags"] = routine
    e.dlsym_hooks["xpc_pipe_create_from_port"] = lambda b: b.mk_stub("xpc_pipe_obj", data=True)

# ---------------- debugger
@S("E1: sysctl KERN_PROC p_flag has P_TRACED")
def sc_debugger_ptraced(e):
    e.p_traced = True

@S("E2: hardware breakpoint armed (bcr0.E=1)")
def sc_debugger_hwbp(e):
    e.hw_bp = "bcr"

@S("E2: hardware watchpoint armed (wcr0.E=1)")
def sc_debugger_hwwp(e):
    e.hw_bp = "wcr"

@S("E3: BRK #0 on dyld all_image_infos->notification (lldb)")
def sc_debugger_brk_notifier(e):
    e.brk_notifier = True

@S("E5: main executable entitlements contain get-task-allow=true")
def sc_debugger_get_task_allow(e):
    e.get_task_allow = True

@S("E4: csops CS_DEBUGGED (bootstrap-only API bit)")
def sc_debugger_cs_debugged(e):
    e.cs_debugged = True

# ---------------- developer mode / emulator
@S("DEV-01/02: developer_mode_status = 1 on iOS 16.4 (kern.osversion 20E247)")
def sc_devmode(e):
    e.sysctl["security.mac.amfi.developer_mode_status"] = 1
    e.ios_ver = (16, 4, 0); e.osversion_post_boot = "20E247"

@S("DEV-01/02: developer_mode_status = 1 on iOS 17.4 (kern.osversion 21E236)")
def sc_devmode_ios17(e):
    e.sysctl["security.mac.amfi.developer_mode_status"] = 1
    e.ios_ver = (17, 4, 0); e.osversion_post_boot = "21E236"

@S("control: iOS 16.4 profile (kern.osversion 20E247), developer mode off")
def sc_clean_ios16(e):
    e.sysctl["security.mac.amfi.developer_mode_status"] = 0
    e.ios_ver = (16, 4, 0); e.osversion_post_boot = "20E247"
    PB = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90"
    e.preboot = {"hash": PB, "nlink": 7}
    for d in ("private", "AppleInternal", "System", "usr", "LocalPolicy.cryptex1.img4"):
        e.present.add("/private/preboot/%s/%s" % (PB, d))

@S("EMU-06: hw.model VPHONE600AP / hw.platform vresearch1 (raw sysctlbyname)")
def sc_emulator_vphone(e):
    e.sysctl["hw.model"] = "VPHONE600AP"; e.sysctl["hw.platform"] = "vresearch1"

@S("EMU-02: tiny L2 cache (hw.l2cachesize=256K)")
def sc_emulator_cache(e):
    e.sysctl["hw.l2cachesize"] = 262144

@S("EMU-05: MTLCreateSystemDefaultDevice()==nil")
def sc_emulator_nometal(e):
    e.no_metal = True

@S("EMU-04: Documents path under /Users/ (Simulator / Mac)")
def sc_emulator_mac_home(e):
    e.home = "/Users/tester/Library/Developer/CoreSimulator/Devices/X/data/Containers/Data/Application/Y"

@S("EMU-07: FactoryData apticket.der accessible (Apple vphone/vresearch VM)")
def sc_emulator_apticket(e):
    e.absent.discard(APTICKET); e.present.add(APTICKET)

# ---------------- integrity
PB = "A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90"
def _preboot(e, nlink, entries):
    e.preboot = {"hash": PB, "nlink": nlink}
    for d in ("private", "AppleInternal", "System", "usr", "LocalPolicy.cryptex1.img4"):
        (e.present if d in entries else e.absent).add("/private/preboot/%s/%s" % (PB, d))

@S("JB-11: preboot <hash>/ has an extra entry (nlink 8, Dopamine jb-XXXX)")
def sc_jb_preboot(e):
    _preboot(e, 8, ("private", "AppleInternal", "System", "usr", "LocalPolicy.cryptex1.img4"))

@S("EMU-01: preboot-backed mount but <hash>/AppleInternal,System missing (VM layout)")
def sc_emulator_preboot(e):
    _preboot(e, 5, ("private", "usr", "LocalPolicy.cryptex1.img4"))

@S("INT-03: main executable LC_ENCRYPTION_INFO_64 cryptid=0 (decrypted/re-signed)")
def sc_cryptid0(e):
    e.cryptid = 0

@S("INT-02: own mach_header magic modified after the bootstrap snapshot")
def sc_int_header(e):
    def mod(b):
        b.emu.write_u8(b.B, 0xCE); b.ev("inject", what="ios_runtime mach_header magic byte 0 -> 0xCE")
    e.pre_ticks.append(mod)

@S("INT-02 (actual semantics): first instruction of libsystem_c exit() patched after start-up")
def sc_hook_exit_patch(e):
    def mod(b):
        a = b.emu.read_u64(b.B + _BI.got_slot("exit"))      # GOT slot of _exit (content10 import table)
        b.emu.write_u32(a, 0x14000002); b.ev("inject", what="exit() prologue -> B #8", at=hex(a))
    e.pre_ticks.append(mod)

@S("INT-05: byte of ios_runtime __TEXT,__text patched")
def sc_int_text(e):
    def mod(b):
        ta, tn = _BI.text
        off = (ta + tn - 1) & ~0xFFFF          # last 64 KiB boundary inside __text
        a = b.B + off
        b.emu.write_u32(a, b.emu.read_u32(a) ^ 0xFFFFFFFF); b.ev("inject", what="__text +%#x patched" % off)
    e.pre_ticks.append(mod)

# ---------------- hooking / instrumentation
@S("E8: Dobby symbols resolvable via dlsym(RTLD_DEFAULT)")
def sc_hook_dobby(e):
    e.dobby_syms = set(DOBBY)

@S("E6: image loaded from a non-pthread (Frida-injected) thread")
def sc_frida_thread(e):
    e.injected_thread = True
    def fire(b):
        for cb in b.addimage_cbs:
            b.phase = "addimage_cb"
            try:
                b.emu.call_address(cb, b.images[-1][0], b.images[-1][2])
            except Exception as ex:
                b.ev("crash", fn="addimage_cb", err=repr(ex)[:200])
    e.pre_ticks.append(fire)

def _region(words):
    import struct
    def f(b):
        a = b.emu.create_buffer(0x4000)
        b.emu.write_bytes(a, b"\0" * 0x4000)
        b.emu.write_bytes(a, b"".join(struct.pack("<I", w) for w in words))
        b.env_regions.append((a, 0x4000)); b.ev("inject", what="anonymous RX region", at=hex(a), words=[hex(w) for w in words])
    return f

@S("E7: anonymous RX region with Frida-Gum context thunk (MRS NZCV / MSR NZCV / BR X30)")
def sc_frida_memsig(e):
    e.pre_ticks.append(_region([0xD10403FF, 0xD53B4200, 0xA9007BE0, 0xD51B4200, 0xD61F03C0]))

@S("E7: anonymous RX region with LDR X16,=lit ; BR X16 trampoline")
def sc_hook_trampoline(e):
    e.pre_ticks.append(_region([0x58000050, 0xD61F0200, 0x41414140, 0x00000001]))

@S("E12: libsystem dladdr prologue patched to LDR X16,#8 ; BR X16")
def sc_hook_dladdr_inline(e):
    def mod(b):
        a = b.emu.find_symbol("_dladdr").address
        b.emu.write_bytes(a, bytes.fromhex("5000005800021fd6")); b.ev("inject", what="dladdr prologue trampoline", at=hex(a))
    e.pre_ticks.append(mod)

@S("JB-14: bind(127.0.0.1:49152) succeeds, kern.osversion 20G75 (probe only runs on '20' builds)")
def sc_jb_port_bind(e):
    e.allow_socket = True; e.bind_ok = True
    e.osversion_post_boot = "20G75"

@S("E3: BRK #0 planted on the dyld notifier after start-up (debugger attached later)")
def sc_debugger_brk_late(e):
    def mod(b):
        notif = b.emu.read_u64(b.aii + 0x10)
        b.emu.write_u32(notif, 0xD4200000); b.ev("inject", what="BRK #0 at notifier", at=hex(notif))
    e.pre_ticks.append(mod)

@S("EMU-08: IODeviceTree:/ 'model' = VPHONE600AP (fake IOKit registry)")
def sc_emulator_iokit(e):
    def cfstr(b, p):
        try:
            buf = b.emu.call_symbol("_malloc", 256)
            ok = b.emu.call_symbol("_CFStringGetCString", p, buf, 256, 0x08000100)
            return b.emu.read_string(buf) if ok else "?"
        except Exception:
            return "?"
    def from_path(b):
        b.ev("iokit", call="IORegistryEntryFromPath", path=b.emu.read_string(b.emu.get_arg(1))); return 0x5003
    def create_prop(b):
        key = cfstr(b, b.emu.get_arg(1)); b.ev("iokit", call="IORegistryEntryCreateCFProperty", key=key)
        if key in ("model", "compatible"):
            data = b"VPHONE600AP\0" if key == "model" else b"vresearch101ap\0"
            p = b.emu.call_symbol("_malloc", len(data)); b.emu.write_bytes(p, data)
            return b.emu.call_symbol("_CFDataCreate", 0, p, len(data))
        return 0
    e.dlsym_hooks["IORegistryEntryFromPath"] = from_path
    e.dlsym_hooks["IORegistryEntryCreateCFProperty"] = create_prop

@S("JB-15 on a '20' (iOS 16) build: enforcing branch of the tweak-timing probe")
def sc_jb_tweak_timing_ios16(e):
    e.tweak_timing = True
    e.sysctl["security.mac.amfi.developer_mode_status"] = 0
    e.ios_ver = (16, 4, 0); e.osversion_post_boot = "20E247"

@S("DEV-01/02: developer_mode_status sysctl missing (ENOENT) on iOS 16.4")
def sc_devmode_enoent_ios16(e):
    e.ios_ver = (16, 4, 0); e.osversion_post_boot = "20E247"

# ---------------- extension: JB-03 polarity, ENV-01 registry, AVCapture, INT-04
@S("JB-03 polarity probe: lstat() fails (ENOENT) but the stat buffer holds S_IFLNK")
def sc_jb_symlink_inverted(e):
    e.lstat_fail_fill = set(JB03_LINKS)

@S("JB-03 on iOS 16.4 profile: all 7 paths are symlinks")
def sc_jb_symlink_ios16(e):
    sc_clean_ios16(e)
    e.symlinks |= set(JB03_LINKS)
    for p in JB03_LINKS: e.absent.discard(p)

@S("ENV-01: userspace reboot - RootDomainUserClient IDs far (>10000) above boot services (iOS 16.4)")
def sc_env_userspace_reboot(e):
    sc_clean_ios16(e); e.ioreg = {"uc_offset": 0x30000}

@S("ENV-01: IOSurfaceRootUserClients opened before IOHIDEventServiceUserClients (iOS 16.4)")
def sc_env_uc_reorder(e):
    sc_clean_ios16(e); e.ioreg = {"reorder": True}

@S("ENV-01: one DriverKit IOUserService registry ID +5000 above its siblings (iOS 16.4)")
def sc_env_uc_outlier(e):
    sc_clean_ios16(e); e.ioreg = {"outlier": True}

@S("control: iOS 17.4 profile, developer mode off")
def sc_clean_ios17(e):
    sc_clean_ios16(e)
    e.ios_ver = (17, 4, 0); e.osversion_post_boot = "21E236"

@S("ENV-01: IOPCIDevice 'wlan' registry ID 500 above IOUserServer 'bcmwlan' (re-enumerated after a userspace reboot) (iOS 17.4)")
def sc_env_wlan_respawn(e):
    sc_clean_ios17(e); e.ioreg = {"wlan_gap": 500}   # PCI nub ID 500 above the DriverKit server

def _av(f):
    def g(b): f(b)
    return g

@S("E10: -[AVCaptureSession startRunning] swizzled (method_setImplementation) after start-up")
def sc_av_swizzle(e):
    e.pre_ticks.append(lambda b: b.av.swizzle("AVCaptureSession", "startRunning"))

@S("E11: inline trampoline (LDR X16,#8; BR X16) written into -[AVCaptureVideoDataOutput setSampleBufferDelegate:queue:]")
def sc_av_inline(e):
    def mod(b):
        imp = b.av.current_imp("AVCaptureVideoDataOutput", "setSampleBufferDelegate:queue:")
        b.emu.write_bytes(imp, bytes.fromhex("5000005800021fd6")); b.ev("inject", what="inline trampoline", at=hex(imp))
    e.pre_ticks.append(mod)

@S("E10 control: -[AVCapturePhotoOutput capturePhotoWithSettings:delegate:] swizzled again (the protector's own target)")
def sc_av_swizzle_photo(e):
    e.pre_ticks.append(lambda b: b.av.swizzle("AVCapturePhotoOutput", "capturePhotoWithSettings:delegate:"))

def _photo(kind):
    def f(b):
        import fakes
        if kind == "clean": data = fakes.jpeg(icc=fakes.display_p3())
        elif kind == "noicc": data = fakes.jpeg(icc=None)
        elif kind == "badicc":
            icc = bytearray(fakes.display_p3()); icc[200:216] = b"\xAA" * 16; data = fakes.jpeg(icc=bytes(icc))
        else: data = fakes.jpeg(icc=fakes.display_p3(), soi=False)
        b.phase = "photo_capture"
        b.ev("inject", what="capturePhotoWithSettings:delegate: with %s photo (%d bytes)" % (kind, len(data)))
        try:
            r = b.av.capture_photo(data); b.ev("photo_capture_done", ret=hex(r))
        except Exception as ex:
            b.ev("crash", fn="photo_capture", err=repr(ex)[:200])
    return f

@S("F1: photo capture through the ForwardingProxy_C delegate, JPEG with Display P3 ICC profile")
def sc_photo_clean(e):
    e.pre_ticks.append(_photo("clean"))

@S("F1: photo capture, JPEG without ICC_PROFILE")
def sc_photo_noicc(e):
    e.pre_ticks.append(_photo("noicc"))

@S("F1: photo capture, JPEG with corrupted ICC profile bytes")
def sc_photo_badicc(e):
    e.pre_ticks.append(_photo("badicc"))

@S("F1: photo capture, data is not a JPEG (PNG magic)")
def sc_photo_notjpeg(e):
    e.pre_ticks.append(_photo("notjpeg"))

@S("INT-04: bundle resource config.json modified between start-up and the 2 s tick")
def sc_int_resource(e):
    def mod(b):
        import os
        p = os.path.join(b.fake_app, "config.json")
        open(p, "ab").write(b" ")
        b.ev("inject", what="appended 1 byte to bundle resource", path="config.json")
    e.pre_ticks.append(mod)

@S("INT-04 control: only skipped paths (_CodeSignature/, .lproj/) modified")
def sc_int_resource_skipped(e):
    def mod(b):
        import os
        for rel in ("_CodeSignature/CodeResources", "en.lproj/Localizable.strings"):
            open(os.path.join(b.fake_app, rel), "ab").write(b" ")
        b.ev("inject", what="modified _CodeSignature/CodeResources and en.lproj/Localizable.strings")
    e.pre_ticks.append(mod)


@S("smoke test: network policy A (tag 0x18, report-only mode 2, host *.revolut.com) forced in the cfg struct; no real network")
def sc_net_policy(e):
    e.net_trace = True
    def cfg(b):
        em, B = b.emu, b.B
        host = em.create_string(".revolut.com")
        ent = em.create_buffer(16); em.write_u64(ent, 1); em.write_u64(ent + 8, host)
        C = B + _BI.data("g_runtime_config")   # policy A block at cfg + 0x28 (see netcfg/make_cfg.py)
        em.write_u8(C + 0x28, b.env.net_mode); em.write_u8(C + 0x29, 0); em.write_u32(C + 0x2C, 0)
        em.write_u32(C + 0x30, 443); em.write_u64(C + 0x38, 5); em.write_u16(C + 0x40, 1)
        em.write_u64(C + 0x48, ent); em.write_u8(C + 0x50, 1)
        b.ev("inject", what="cfg tag 0x18 policy A forced (mode %d, 1 host)" % b.env.net_mode)
    e.pre_objc.append(cfg)
    e.pre_ticks.append(cfg)
    def probe(b):
        # exercise one hooked egress path: policy A check on a host
        em = b.emu
        try:
            out = em.create_buffer(16)
            r = em.call_address(b.B + _BI.sym("rasp_net_policyA_check_host"), em.create_string("api.revolut.com"), 443, out)
            b.ev("net_policyA_call", ret=hex(r))
        except Exception as ex:
            b.ev("crash", fn="net_policyA_call", err=repr(ex)[:200])
    e.pre_ticks.append(probe)

@S("smoke test: network policy A in enforce mode 1 (TLS probe path; sockets refused)")
def sc_net_policy_enforce(e):
    sc_net_policy(e); e.net_mode = 1

@S("E10 on an iOS 16.4 ('20') build: -[AVCaptureSession startRunning] swizzled after start-up")
def sc_av_swizzle_ios16(e):
    sc_clean_ios16(e); sc_av_swizzle(e)

@S("E11 on an iOS 16.4 ('20') build: inline trampoline in -[AVCaptureVideoDataOutput setSampleBufferDelegate:queue:]")
def sc_av_inline_ios16(e):
    sc_clean_ios16(e); sc_av_inline(e)


# ---------------- camera on the real AVFCapture classes (iOS 17.2.1 device build, realav.py)
def _real(e):
    e.real_av = True
    def snap(b):
        import realav
        realav.dump_snapshot(b)
    e.pre_ticks.insert(0, snap)

@S("control on real AVFCapture classes: snapshot taken, nothing modified")
def sc_rav_clean(e):
    _real(e)

@S("E10 on real AVFCapture: -[AVCaptureSession startRunning] swizzled (method_setImplementation) after start-up")
def sc_rav_swizzle(e):
    _real(e); sc_av_swizzle(e)

def _swizzle_cls_method(cls, sel):
    def mod(b):
        import fakes
        em = b.emu; c = em.call_symbol("_objc_getClass", em.create_string(cls))
        m = em.call_symbol("_class_getClassMethod", c, b.av.sel(sel))
        new = fakes.code(em, fakes.PROLOGUE_IMP); old = em.call_symbol("_method_setImplementation", m, new)
        b.ev("inject", what="method_setImplementation +[%s %s]" % (cls, sel), old=hex(old), new=hex(new))
    return mod

@S("E10 on real AVFCapture: +[AVCaptureStillImageOutput jpegStillImageNSDataRepresentation:] swizzled (monitored class method)")
def sc_rav_swizzle_cls(e):
    _real(e); e.pre_ticks.append(_swizzle_cls_method("AVCaptureStillImageOutput", "jpegStillImageNSDataRepresentation:"))

@S("E10 control on real AVFCapture: +[AVCaptureVideoPreviewLayer layerWithSession:] swizzled (not in the monitored list)")
def sc_rav_swizzle_unmonitored(e):
    _real(e); e.pre_ticks.append(_swizzle_cls_method("AVCaptureVideoPreviewLayer", "layerWithSession:"))

@S("E10 on real AVFCapture: -[CALayer addSublayer:] swizzled (inherited by AVCaptureVideoPreviewLayer)")
def sc_rav_swizzle_calayer(e):
    _real(e); e.pre_ticks.append(lambda b: b.av.swizzle("CALayer", "addSublayer:"))

@S("E11 on real AVFCapture: inline trampoline (LDR X16,#8; BR X16) over the real prologue of -[AVCaptureVideoDataOutput setSampleBufferDelegate:queue:]")
def sc_rav_inline(e):
    _real(e); sc_av_inline(e)

@S("E11 on real AVFCapture: ADRP X16 / ADD X16 / BR X16 over the real prologue of -[AVCaptureSession startRunning]")
def sc_rav_inline_adrp(e):
    _real(e)
    def mod(b):
        imp = b.av.current_imp("AVCaptureSession", "startRunning")
        b.emu.write_bytes(imp, bytes.fromhex("10000090100200910002" + "1fd6"))
        b.ev("inject", what="ADRP/ADD/BR X16 trampoline", at=hex(imp))
    e.pre_ticks.append(mod)

@S("E10 control on real AVFCapture: -[AVCapturePhotoOutput capturePhotoWithSettings:delegate:] swizzled again")
def sc_rav_swizzle_photo(e):
    _real(e); sc_av_swizzle_photo(e)

@S("F1 on real AVFCapture: capture through the swizzled real AVCapturePhotoOutput, JPEG with Display P3 ICC profile")
def sc_rav_photo_clean(e):
    _real(e); e.pre_ticks.append(_photo("clean"))

@S("F1 on real AVFCapture: JPEG without ICC_PROFILE")
def sc_rav_photo_noicc(e):
    _real(e); e.pre_ticks.append(_photo("noicc"))

@S("F1 on real AVFCapture: JPEG with corrupted ICC profile bytes")
def sc_rav_photo_badicc(e):
    _real(e); e.pre_ticks.append(_photo("badicc"))

@S("F1 on real AVFCapture: data is not a JPEG (PNG magic)")
def sc_rav_photo_notjpeg(e):
    _real(e); e.pre_ticks.append(_photo("notjpeg"))

@S("E10 on real AVFCapture, iOS 16.4 ('20') build: -[AVCaptureSession startRunning] swizzled")
def sc_rav_swizzle_ios16(e):
    sc_clean_ios16(e); sc_rav_swizzle(e)

@S("E11 on real AVFCapture, iOS 16.4 ('20') build: inline trampoline in -[AVCaptureVideoDataOutput setSampleBufferDelegate:queue:]")
def sc_rav_inline_ios16(e):
    sc_clean_ios16(e); sc_rav_inline(e)


# ======================================================================== network module via real TLV
import netfakes

@S("NET smoke: real TLV tags 0x18+0x19 injected into dp_parse_config_tlv (enforce), hooks only")
def sc_net_cfg_smoke(e):
    netfakes.setup(e, a={"mode": 2, "min_sct": 0, "hosts": [[1, "revolut.com"]]},
                   b={"mode": 2, "entries": [{"flags": 1, "host": "revolut.com", "pins": ["AAAA"], "backup": []}]})

@S("NET: policy A enforce, host on list, clean TLS peer (self-made CA) -> probe")
def sc_net_a_probe(e):
    netfakes.setup(e, a={"mode": 2, "min_sct": 0, "hosts": [[1, "revolut.com"]]},
                   net={"dns": {"*": "10.0.0.5"}, "servers": {"*": "good"}})
    e.pre_ticks.append(lambda b: netfakes.egress(b, "api.revolut.com", "443", "nw"))

@S("NET: policy A enforce, host on list, TLS peer with 1 valid embedded SCT from a known log (min_sct=1)")
def sc_net_a_ct_ok(e):
    netfakes.setup(e, a={"mode": 2, "min_sct": 1, "hosts": [[1, "revolut.com"]]},
                   net={"dns": {"*": "10.0.0.5"}, "servers": {"*": {"kind": "good", "scts": [{"log": "logA"}]}}})
    e.pre_ticks.append(lambda b: netfakes.inject_ct_loglist(b, ["logA", "logB"]))
    e.pre_ticks.append(lambda b: netfakes.egress(b, "api.revolut.com", "443", "nw"))


# ---------------- network module scenarios
def _A(mode=2, min_sct=1, hosts=([1, "revolut.com"],), probe_all=0):
    return {"mode": mode, "min_sct": min_sct, "hosts": list(hosts), "probe_all": probe_all}

def _net(scts=(("logA",),), kind="good", dns=None, **kw):
    srv = {"kind": kind, "scts": [dict(log=l[0], **(l[1] if len(l) > 1 else {})) for l in scts]} if scts is not None else kind
    d = {"dns": dns or {"api.revolut.com": "10.0.0.5", "evil.example.com": "10.0.0.6", "*": None}, "servers": {"*": srv}}
    d.update(kw); return d

def _go(e, host="api.revolut.com", via="nw", logs=("logA", "logB")):
    if logs: e.pre_ticks.append(lambda b: netfakes.inject_ct_loglist(b, list(logs)))
    if via == "write": e.pre_ticks.append(lambda b: netfakes.egress_write(b, host))
    else: e.pre_ticks.append(lambda b: netfakes.egress(b, host, "443", via))

@S("NET-A1 policy A enforce: listed host, leaf with valid SCT (logA), min_sct=1")
def sc_netA_ct_ok(e): netfakes.setup(e, a=_A(), net=_net()); _go(e)

@S("NET-A2 policy A enforce: host NOT on list (evil.example.com) -> no probe")
def sc_netA_unlisted(e): netfakes.setup(e, a=_A(), net=_net()); _go(e, "evil.example.com")

@S("NET-A3 policy A enforce: leaf without SCTs (MITM-style cert)")
def sc_netA_nosct(e): netfakes.setup(e, a=_A(), net=_net(scts=None)); _go(e)

@S("NET-A4 policy A enforce: SCT signature invalid")
def sc_netA_badsig(e): netfakes.setup(e, a=_A(), net=_net(scts=(("logA", {"bad_sig": True}),))); _go(e)

@S("NET-A5 policy A enforce: SCT from a log not in the CT log list")
def sc_netA_unknownlog(e): netfakes.setup(e, a=_A(), net=_net(scts=(("logZ",),))); _go(e)

@S("NET-A6 policy A enforce: 1 valid SCT but min_sct=2")
def sc_netA_toofew(e): netfakes.setup(e, a=_A(min_sct=2), net=_net()); _go(e)

@S("NET-A7 policy A enforce: 2 valid SCTs (logA+logB), min_sct=2")
def sc_netA_two(e): netfakes.setup(e, a=_A(min_sct=2), net=_net(scts=(("logA",), ("logB",)))); _go(e)

@S("NET-A8 policy A REPORT-ONLY (mode 1): leaf without SCTs")
def sc_netA_nosct_report(e): netfakes.setup(e, a=_A(mode=1), net=_net(scts=None)); _go(e)

@S("NET-A9 policy A enforce: no CT log list installed (support.txt unsigned), valid SCT")
def sc_netA_nolist(e): netfakes.setup(e, a=_A(), net=_net()); _go(e, logs=())

@S("NET-A10 policy A enforce: DNS failure for listed host")
def sc_netA_dnsfail(e): netfakes.setup(e, a=_A(), net=_net(dns={"*": None})); _go(e)

@S("NET-A11 policy A enforce: TCP connect refused")
def sc_netA_refused(e): netfakes.setup(e, a=_A(), net=_net(refuse=True)); _go(e)

@S("NET-A12 policy A enforce, probe_all=1: unlisted host is probed too (no SCT)")
def sc_netA_probeall(e): netfakes.setup(e, a=_A(probe_all=1), net=_net(scts=None)); _go(e, "evil.example.com")

PROXY = {"HTTPEnable": 1, "HTTPProxy": "10.9.9.9", "HTTPPort": 8888, "HTTPSEnable": 1, "HTTPSProxy": "10.9.9.9", "HTTPSPort": 8888,
         "__SCOPED__": {"en0": {"HTTPEnable": 1, "HTTPProxy": "10.9.9.9", "HTTPPort": 8888}}}
VPN = {"__SCOPED__": {"en0": {}, "utun2": {}, "ipsec0": {}}}

@S("NET-A13 policy A enforce: system HTTP proxy set (10.9.9.9:8888), valid SCT upstream")
def sc_netA_proxy(e): netfakes.setup(e, a=_A(), net=_net(proxy_settings=PROXY, proxy={"ip": "10.9.9.9", "port": 8888}, dns={"api.revolut.com": "10.0.0.5", "10.9.9.9": "10.9.9.9", "*": None})); _go(e)

@S("NET-A14 policy A enforce: VPN interfaces in __SCOPED__ (utun2, ipsec0), valid SCT")
def sc_netA_vpn(e): netfakes.setup(e, a=_A(), net=_net(proxy_settings=VPN)); _go(e)

@S("NET-A16 policy A enforce: system proxy set AND VPN interfaces (utun2/ipsec0) in __SCOPED__, valid SCT")
def sc_netA_proxy_vpn(e):
    P = dict(PROXY); P["__SCOPED__"] = {"en0": {}, "utun2": {}, "ipsec0": {}}
    netfakes.setup(e, a=_A(), net=_net(proxy_settings=P, proxy={"ip": "10.9.9.9", "port": 8888}, dns={"api.revolut.com": "10.0.0.5", "10.9.9.9": "10.9.9.9", "*": None})); _go(e)

@S("NET-A15 policy A enforce via hooked send() (tag 0x11): TLS ClientHello SNI=api.revolut.com, no SCT")
def sc_netA_write(e): netfakes.setup(e, a=_A(), net=_net(scts=None), overrides={0x11: b"\x01"}); _go(e, via="write")

@S("NET-H hooks: tags 0x18+0x19 with 0x11 (write) and 0x22 (send) enabled; fishhook callback fired on CFNetwork/libnetwork")
def sc_net_hooks(e):
    netfakes.setup(e, a=_A(), b={"mode": 2, "entries": [{"flags": 1, "host": "revolut.com", "pins": ["x"]}]},
                   net=_net(), overrides={0x11: b"\x01", 0x22: b"\x01"})
    e.pre_ticks.append(netfakes.fire_rebind)

def _B(pins=None, mode=2, probe_all=0, anchors=(), expiry=4102444800, host="revolut.com"):
    return {"mode": mode, "probe_all": probe_all, "entries": [{"flags": 1, "host": host, "pins": list(pins or []), "backup": list(anchors), "expiry": expiry}]}

def _leafpin(): return netfakes.spki_pin(netfakes.gen_pki("unknown.example", "good")[2])
def _capin(): return netfakes.spki_pin(netfakes.gen_pki("unknown.example", "good")[3])
NETB = lambda **kw: _net(scts=None, **kw)

@S("NET-B1 policy B enforce: leaf SPKI pin matches")
def sc_netB_pin_ok(e): netfakes.setup(e, b=_B([_leafpin()]), net=NETB()); _go(e, logs=())

@S("NET-B2 policy B enforce: CA SPKI pin matches (intermediate/root pinning)")
def sc_netB_capin_ok(e): netfakes.setup(e, b=_B([_capin()]), net=NETB()); _go(e, logs=())

@S("NET-B3 policy B enforce: pin mismatch")
def sc_netB_pin_bad(e): netfakes.setup(e, b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]), net=NETB()); _go(e, logs=())

@S("NET-B4 policy B REPORT-ONLY (mode 1): pin mismatch")
def sc_netB_pin_bad_report(e): netfakes.setup(e, b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], mode=1), net=NETB()); _go(e, logs=())

@S("NET-B5 policy B enforce: pins expired (expiry in the past), no anchors -> pin set dropped")
def sc_netB_expired(e): netfakes.setup(e, b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], expiry=1000), net=NETB()); _go(e, logs=())

@S("NET-B6 policy B enforce, probe_all=1, no pins: system trust (SecTrustEvaluateWithError=true)")
def sc_netB_systrust_ok(e): netfakes.setup(e, b=_B([], probe_all=1), net=NETB(sectrust=True)); _go(e, logs=())

@S("NET-B7 policy B enforce, probe_all=1, no pins: system trust fails (MITM CA not trusted)")
def sc_netB_systrust_bad(e): netfakes.setup(e, b=_B([], probe_all=1), net=NETB(sectrust=False)); _go(e, logs=())

@S("NET-B8 policy B enforce: host not on list, probe_all=0")
def sc_netB_unlisted(e): netfakes.setup(e, b=_B([_leafpin()]), net=NETB()); _go(e, "evil.example.com", logs=())

@S("NET-AB policy A+B enforce: valid SCT and matching pin")
def sc_netAB_ok(e): netfakes.setup(e, a=_A(), b=_B([_capin()]), net=_net()); _go(e)

# ---------------- network module: ObjC entry points (swizzled URL-loading APIs), tag 0x28 (DNS addresses), tag 0x29 (probe cipher list)
import netobjc
URL = "https://api.revolut.com/v1/me"

def _O(e, api, a=None, b=None, net=None, url=URL, logs=("logA", "logB"), **kw):
    netfakes.setup(e, a=a, b=b, net=net or _net())
    netobjc.setup(e)
    if logs: e.pre_ticks.append(lambda b_: netfakes.inject_ct_loglist(b_, list(logs)))
    e.pre_ticks.append(lambda b_: netobjc.drive(b_, api, url, **kw))

@S("NET-O1 -[NSURLSessionTask resume] (resume_dxp) policy A enforce: valid SCT")
def sc_netO_resume_ok(e): _O(e, "resume", a=_A())

@S("NET-O2 -[NSURLSessionTask resume] (resume_dxp) policy A enforce: leaf without SCTs -> cancel")
def sc_netO_resume_deny(e): _O(e, "resume", a=_A(), net=_net(scts=None))

@S("NET-O3 -[NSURLSessionTask resume] (resume_dxp) policy A REPORT-ONLY: leaf without SCTs")
def sc_netO_resume_report(e): _O(e, "resume", a=_A(mode=1), net=_net(scts=None))

@S("NET-O4 -[NSURLSessionTask resume] (resume_dxp) policy A enforce: host not on list")
def sc_netO_resume_unlisted(e): _O(e, "resume", a=_A(), net=_net(scts=None), url="https://evil.example.com/x")

@S("NET-O18 -[NSURLSessionTask resume] policy A enforce, no SCTs, URL with explicit port :443 (port gate)")
def sc_netO_resume_port(e): _O(e, "resume", a=_A(), net=_net(scts=None), url="https://api.revolut.com:443/v1/me")

@S("NET-O19 -[NSURLSessionTask resume] policy A enforce, no SCTs, http:// scheme (scheme gate)")
def sc_netO_resume_http(e): _O(e, "resume", a=_A(), net=_net(scts=None), url="http://api.revolut.com/v1/me")

@S("NET-O5 -[WKWebView loadRequest:] policy A enforce: valid SCT")
def sc_netO_web_ok(e): _O(e, "loadRequest", a=_A())

@S("NET-O6 -[WKWebView loadRequest:] policy A enforce: leaf without SCTs -> nil")
def sc_netO_web_deny(e): _O(e, "loadRequest", a=_A(), net=_net(scts=None))

@S("NET-O7 -[WKWebView loadRequest:] policy A REPORT-ONLY: leaf without SCTs")
def sc_netO_web_report(e): _O(e, "loadRequest", a=_A(mode=1), net=_net(scts=None))

@S("NET-O8 WebView auth challenge (CAPWebViewDelegationHandler) policy B enforce: leaf pin matches")
def sc_netO_auth_pin_ok(e): _O(e, "auth", b=_B([_leafpin()]), net=NETB(), logs=())

@S("NET-O9 WebView auth challenge (CAPWebViewDelegationHandler) policy B enforce: pin mismatch")
def sc_netO_auth_pin_bad(e): _O(e, "auth", b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]), net=NETB(), logs=())

@S("NET-O10 WebView auth challenge policy B REPORT-ONLY: pin mismatch")
def sc_netO_auth_pin_bad_report(e): _O(e, "auth", b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], mode=1), net=NETB(), logs=())

@S("NET-O11 +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:] policy A enforce: valid SCT")
def sc_netO_conn_async_ok(e): _O(e, "conn_async", a=_A())

@S("NET-O12 +[NSURLConnection sendAsynchronousRequest:queue:completionHandler:] policy A enforce: no SCTs")
def sc_netO_conn_async_deny(e): _O(e, "conn_async", a=_A(), net=_net(scts=None))

@S("NET-O13 +[NSURLConnection sendSynchronousRequest:returningResponse:error:] policy A enforce: valid SCT")
def sc_netO_conn_sync_ok(e): _O(e, "conn_sync", a=_A())

@S("NET-O14 +[NSURLConnection sendSynchronousRequest:returningResponse:error:] policy A enforce: no SCTs")
def sc_netO_conn_sync_deny(e): _O(e, "conn_sync", a=_A(), net=_net(scts=None))

@S("NET-O20 +[NSURLConnection sendSynchronousRequest:returningResponse:error:] policy A enforce: no SCTs, error pointer NULL")
def sc_netO_conn_sync_deny_nilerr(e): _O(e, "conn_sync", a=_A(), net=_net(scts=None), nil_error=True)

@S("NET-O15 -[NSURLConnection start] (dxp_start) policy B enforce: pin matches")
def sc_netO_conn_start_ok(e): _O(e, "conn_start", b=_B([_leafpin()]), net=NETB(), logs=())

@S("NET-O16 -[NSURLConnection start] (dxp_start) policy B enforce: pin mismatch -> cancel")
def sc_netO_conn_start_deny(e): _O(e, "conn_start", b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="]), net=NETB(), logs=())

@S("NET-O17 -[NSURLConnection start] policy B REPORT-ONLY: pin mismatch")
def sc_netO_conn_start_report(e): _O(e, "conn_start", b=_B(["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], mode=1), net=NETB(), logs=())

DNS2 = {"api.revolut.com": ["10.0.0.5", "10.0.0.8"], "*": None}

@S("NET-T28a tag 0x28=0 (shipped value): host resolves to 2 addresses, first refused, second serves a valid SCT")
def sc_net28_off(e):
    netfakes.setup(e, a=_A(), net=_net(dns=DNS2, refuse_ips=["10.0.0.5"]), overrides={0x28: b"\x00"}); _go(e)

@S("NET-T28b tag 0x28=1: host resolves to 2 addresses, first refused, second serves a valid SCT")
def sc_net28_on(e):
    netfakes.setup(e, a=_A(), net=_net(dns=DNS2, refuse_ips=["10.0.0.5"]), overrides={0x28: b"\x01"}); _go(e)

@S("NET-T28c tag 0x28=1: host resolves to 3 addresses, all serve a leaf without SCTs")
def sc_net28_on_allbad(e):
    netfakes.setup(e, a=_A(), net=_net(scts=None, dns={"api.revolut.com": ["10.0.0.5", "10.0.0.8", "10.0.0.9"], "*": None}), overrides={0x28: b"\x01"}); _go(e)

PROXY_NET = dict(proxy_settings=PROXY, proxy={"ip": "10.9.9.9", "port": 8888}, dns={"api.revolut.com": "10.0.0.5", "10.9.9.9": "10.9.9.9", "*": None})

@S("NET-T29a tag 0x29=1 (shipped value): system HTTP proxy set, valid SCT upstream; probe ClientHello cipher list recorded")
def sc_net29_on(e): netfakes.setup(e, a=_A(), net=_net(**PROXY_NET), overrides={0x29: b"\x01"}); _go(e)

@S("NET-T29b tag 0x29=0: system HTTP proxy set, valid SCT upstream; probe ClientHello cipher list recorded")
def sc_net29_off(e): netfakes.setup(e, a=_A(), net=_net(**PROXY_NET), overrides={0x29: b"\x00"}); _go(e)

@S("NET-T29c tag 0x29=0: no system proxy, valid SCT; probe ClientHello cipher list recorded")
def sc_net29_off_noproxy(e): netfakes.setup(e, a=_A(), net=_net(), overrides={0x29: b"\x00"}); _go(e)

# ENV-01 +0x94 outlier (population B = non-DriverKit/non-UserClient services, needs > 7 entries)
BOOT_KEXTS = [0x2, 0x3, 0x4, 0x5, 0x6, 0x7]            # 6 more boot-time kernel services -> B = 13
@S("ENV-01 +0x94 trigger: 13 kernel services all registered before every user client / DriverKit service (userspace reboot) (iOS 16.4)")
def sc_env_uc_outlier_hit(e):
    sc_clean_ios16(e); e.ioreg = {"kernel_extra": BOOT_KEXTS}

@S("ENV-01 +0x94 control: 13 kernel services, 3 registered late (interleaved with user clients, like a real device) (iOS 16.4)")
def sc_env_uc_outlier_ctl(e):
    sc_clean_ios16(e); e.ioreg = {"kernel_extra": [0x81, 0x82, 0x83, 0x421, 0x5000, 0x5100]}
