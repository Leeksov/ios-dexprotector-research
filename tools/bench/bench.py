#!/usr/bin/env python3
"""Chomper test bench for the DexProtector iOS RASP framework (ios_runtime, Revolut build).

python3 bench.py --scenario clean|jb_files|... [--ticks-slow N] [--ticks-fast N] [-v] [--json out.json]
python3 bench.py --list
python3 bench.py --all            # run every scenario in a subprocess, write results.json + results.md

Safety:
  * the host filesystem is never written: every mutating file op is refused unless its real path
    is inside $DP_WORK/bench_fakefs/ (the virtual app container / HOME); the rootfs is read-only.
  * rasp_react_wipe_app_container and rasp_react_show_block_screen are stubbed and logged; the
    report sinks (rasp_report_sink_enforce / _observe) are stubbed (no network); sockets are refused.

Addresses: every function and global is looked up by name in the build file that matches DP_BIN
(tools/dpbuild.py, written by tools/locate/locate.py).
"""
import sys, os, json, struct, logging, argparse, time, subprocess
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, HERE)
import dpenv, dpbuild
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
from unicorn.arm64_const import *
from unicorn import UC_HOOK_MEM_WRITE, UC_HOOK_CODE
from scenarios import SCENARIOS, Env

BIN = dpenv.BIN
ROOT = dpenv.ROOTFS
CACHE = os.path.join(HERE, "cache")
FAKEFS = dpenv.work("bench_fakefs")

# ---------------------------------------------------------------- addresses (image base 0, from the build file)
BI = dpbuild.for_binary(BIN) if os.path.exists(BIN) else dpbuild.load()
S, G = BI.sym, BI.data
G_THREAT_FLAGS = G("g_rasp_threat_flags")
G_API_BITS = G("g_rasp_api_state_bits")
G_LAST_ERROR = G("g_rasp_last_error_code")
G_MONITOR_ENABLED = G("g_rasp_monitor_enabled")
G_FAST_STARTED = G("g_rasp_fast_monitor_started")
INITFUNCS = BI.init_funcs
SLOW_TICK, FAST_TICK = S("rasp_slow_monitor_tick"), S("rasp_fast_monitor_tick")
IMAGE_END = BI.image_end

DETECTOR_IDS = {   # name -> inventory id   return value logged on every call
    "rasp_check_jb_paths_svc_access_a": "JB-01",
    "rasp_check_jb_paths_svc_access_b": "JB-02",
    "rasp_check_jb_symlinks_lstat": "JB-03",
    "rasp_check_jb_rootfs_md0": "JB-04",
    "rasp_check_jb_rootfs_not_apfs": "JB-05",
    "rasp_check_jb_rootfs_not_sealed_snapshot": "JB-06",
    "rasp_check_jb_multiple_root_mounts": "JB-07",
    "rasp_check_jb_var_jb": "JB-08",
    "rasp_check_stub_disabled": "JB-09",
    "rasp_check_jb_dopamine_jbserver_xpc": "JB-10",
    "rasp_check_jb_preboot_layout_raw": "JB-11",
    "rasp_check_amfi_sysctl_oid_consistency": "JB-12",
    "rasp_check_bundle_owner_root": "JB-13",
    "rasp_check_localhost_port_bind": "JB-14",
    "rasp_check_jb_tweak_service_timing": "JB-15",
    "rasp_check_emulator": "EMU",
    "rasp_check_vm_preboot_layout_raw": "EMU-01",
    "rasp_check_vphone_hw_sysctl_raw": "EMU-06",
    "rasp_check_apticket_factorydata": "EMU-07",
    "rasp_check_vm_iokit_registry": "EMU-08",
    "rasp_check_devmode_sysctl": "DEV-01",
    "rasp_check_devmode_raw_syscall": "DEV-02",
    "rasp_check_code_integrity": "INT-01",
    "rasp_check_macho_header_integrity": "INT-02",
    "rasp_check_main_exe_cryptid": "INT-03",
    "rasp_hash_bundle_resources": "INT-04",
    "rasp_check_bundle_file_hash_block": "INT-04b",
    "rasp_check_bundle_image_text_hash": "INT-05",
    "rasp_first_run_image_section_check": "INT-06",
    "rasp_check_env_metrics": "ENV-01",
    "rasp_check_debugger_p_traced": "E1",
    "rasp_check_debugger_hw_breakpoints": "E2",
    "rasp_check_debugger_dyld_notifier_brk": "E3",
    "rasp_check_debugger_get_task_allow": "E5",
    "rasp_dyld_addimage_injected_thread_check": "E6",
    "rasp_scan_memory_signatures": "E7",
    "rasp_check_dobby_symbols": "E8",
    "rasp_check_avcapture_imp_swizzle": "E10",
    "rasp_check_avcapture_imp_inline_hook": "E11",
    "rasp_check_vpn_proxy": "F9",
}
DETECTORS = {S(n): (i, n) for n, i in DETECTOR_IDS.items() if BI.has_sym(n)}   # addr -> (id, name)
VOID_DETS = {"JB-01", "JB-02", "JB-03", "ENV-01", "EMU", "E5", "E7", "EMU-08", "INT-05", "E6", "E10", "E11"}   # void: result via flags/events only
INVERTED_DETS = {"INT-03"}   # returns 1 = OK (encrypted); 0 = hit
PTR_DETS = {"INT-04", "INT-04b"}
API_SETTERS = {S("rasp_api_set_" + n): n for n in ("debugger", "emulator", "unencrypted", "jailbreak", "devmode",
                                                 "jailbreak_summary", "hooking", "env_anomaly")}
FLAG_CODES = [(0x2A0, 750), (0x40, 752), (0x100, 751), (0x02, 754), (0x10, 773), (0x0C, 761),
              (0x400, 796), (0x800, 797), (0x1000, 798), (0x2000, 799), (0x4000, 4096)]


def static_material():
    """Decrypted __content1 (real string pool) + decoded __content7/__content8 ObjC names (static decryptors)."""
    os.makedirs(CACHE, exist_ok=True)
    f = os.path.join(CACHE, "static_%s.json" % BI.sha256[:12])
    if os.path.exists(f):
        return json.load(open(f))
    import static_decrypt as sd
    raw = open(BIN, "rb").read()
    m = sd.MachO(raw); _, nonce8, vs = m.vtable()
    k_pool = BI.keys["string_pool"]   # WB-1(blobs["string_pool"])
    k_name = BI.keys["objc_names"]    # WB-1(blobs["objc_names"])
    _, a1, n1 = vs["__content1"]
    pool = sd.ctr(k_pool, nonce8, 1).update(m.read(a1, n1))
    out = {"pool_va": vs["__content2"][1], "pool": pool.hex(), "names": {}}
    for sect, tag in (("__content7", 7), ("__content8", 8)):
        _, a, n = vs[sect]
        data = m.read(a, n); off = 0; idx = 0; recs = []
        while off < len(data):
            e = data.index(b"\0", off); h = data[off:e]
            if not h: break
            recs.append([a + off, sd.ctr(k_name, nonce8, tag, idx).update(bytes.fromhex(h.decode())).hex()])
            off = e + 1; idx += 1
        out["names"][sect] = recs
    json.dump(out, open(f, "w"))
    return out


class Bench:
    def __init__(self, scenario="clean", verbose=False):
        self.scn_name = scenario
        self.env = Env()
        SCENARIOS[scenario]["setup"](self.env)
        logging.basicConfig(level=logging.INFO if verbose else logging.ERROR, format="%(name)s: %(message)s")
        if not verbose: logging.disable(logging.WARNING)
        self.log = logging.getLogger("bench")
        self.log.setLevel(logging.INFO if verbose else logging.CRITICAL)
        self.verbose = verbose
        self.events = []; self.det_calls = {}; self.phase = "load"
        emu = self.emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path=ROOT, logger=self.log)
        self.mod = emu.load_module(BIN, exec_init_array=False, exec_objc_init=False)
        self.B = self.mod.base
        self.stubs = {}; self.stubname = {}
        self.retstack = []
        self.vclock = 1000000
        self.addimage_cbs = []
        self.env_regions = []
        import fakes
        self.ioreg = fakes.IOReg(self, fakes.ioreg_tree(**self.env.ioreg))
        self.ioreg_hooks = self.ioreg.hooks()
        from symtool import Sym
        self.sym = Sym(emu)
        orig_crash = emu.crash
        def crash(msg, exc=None):
            uc = emu.uc
            self.crash_ctx = {"pc": uc.reg_read(UC_ARM64_REG_PC), "lr": uc.reg_read(UC_ARM64_REG_LR),
                              "x": [uc.reg_read(UC_ARM64_REG_X0 + i) for i in range(8)], "fpchain": self.fpchain()}
            return orig_crash(msg, exc)
        emu.crash = crash
        self.crash_ctx = None
        self.root_path = ROOT
        if self.env.real_av:
            import realav
            self.realav = realav.Mapped(self)
        self._setup_paths()
        self._setup_fs_guard()
        self._setup_images()
        self._setup_base_hooks()
        self._setup_syscalls()
        self._setup_instrumentation()

    # ------------------------------------------------------------ logging
    def ev(self, kind, **kw):
        kw = {"kind": kind, "phase": self.phase, **kw}
        self.events.append(kw)
        if kind not in ("det",) or self.verbose or kw.get("ret"):
            print("  [%s] %s %s" % (self.phase, kind, " ".join("%s=%s" % (k, v) for k, v in kw.items() if k not in ("kind", "phase"))))

    # ------------------------------------------------------------ virtual paths / FS guard
    def _setup_paths(self):
        io = self.emu.ios_os
        self.exe_path = io.executable_path                       # .../<uuid>/ios_runtime.app/ios_runtime
        self.app_dir = os.path.dirname(self.exe_path)
        self.fw_path = self.app_dir + "/Frameworks/ios_runtime.framework/ios_runtime"
        self.home = "/private/var/mobile/Containers/Data/Application/6A1C9F52-1B6E-4C0B-9D9A-5C2D7E0B1A11"
        import shutil
        self.fakefs = os.path.join(FAKEFS, self.scn_name)
        if os.path.isdir(self.fakefs) and os.path.abspath(self.fakefs).startswith(os.path.abspath(FAKEFS) + os.sep):
            shutil.rmtree(self.fakefs)
        self.fake_home = os.path.join(self.fakefs, "home")
        self.fake_app = os.path.join(self.fakefs, "app")
        for d in ("Documents", "Library/Preferences", "Library/Caches", "tmp"):
            os.makedirs(os.path.join(self.fake_home, d), exist_ok=True)
        os.makedirs(self.fake_app, exist_ok=True)
        import fakes
        fakes.populate_bundle(self.fake_app)                                     # resources for INT-04
        exe_stub = os.path.join(self.fake_app, os.path.basename(self.exe_path))   # placeholder so realpath() works
        if not os.path.exists(exe_stub): open(exe_stub, "wb").close()
        io.forward_path(self.home, self.fake_home)
        io.forward_path(self.app_dir, self.fake_app)
        for d in ("Documents", "Library", "Library/Preferences", "Library/Caches", "tmp"):
            io.forward_path(self.home + "/" + d, os.path.join(self.fake_home, d))
        with self.emu.memory_scope() as mem:
            self.emu.call_symbol("_setenv", mem.create_string("HOME"), mem.create_string(self.env.home or self.home), 1)
            self.emu.call_symbol("_setenv", mem.create_string("CFFIXED_USER_HOME"), mem.create_string(self.env.home or self.home), 1)

    def _setup_fs_guard(self):
        o = self.emu.os
        fake = os.path.abspath(self.fakefs)
        bench = self
        orig_grp = o._get_real_path
        prefixes = [(self.home, self.fake_home), (self.app_dir, self.fake_app)]
        prefixes += [(v[8:], r) for v, r in prefixes if v.startswith("/private/var/")]   # /var/... aliases
        def grp(path):
            ap = o._get_absolute_path(path) if not path.startswith("/") else path
            for v, r in prefixes:
                if ap == v or ap.startswith(v + "/"):
                    return os.path.join(r, ap[len(v):].lstrip("/"))
            return orig_grp(path)
        o._get_real_path = grp
        def inside(p):
            try: r = os.path.abspath(o._get_real_path(p))
            except Exception: return False
            return r.startswith(fake + os.sep) or r == fake
        def guard(name, npath=1):
            orig = getattr(o, name)
            def w(*a):
                for p in a[:npath]:
                    if isinstance(p, str) and not inside(p):
                        bench.ev("fs_write_refused", op=name, path=p)
                        raise PermissionError(p)
                return orig(*a)
            setattr(o, name, w)
        for n in ("unlink", "rmdir", "mkdir", "chmod", "chown", "lchown", "symlink"):
            guard(n)
        guard("rename", 2); guard("link", 2)
        orig_read = o.read
        def g_read(fd, size):
            try: return orig_read(fd, size)
            except AssertionError: raise IsADirectoryError(fd)   # read() on a directory fd -> error, like EISDIR
        o.read = g_read
        orig_open = o._open
        def g_open(path, flags, mode):
            if flags & (0x1 | 0x2 | 0x200 | 0x400 | 0x8) and not inside(path):
                bench.ev("fs_write_refused", op="open", path=path, flags=hex(flags))
                raise PermissionError(path)
            return orig_open(path, flags, mode)
        o._open = g_open

    # ------------------------------------------------------------ dyld image list (fake main exe first)
    def _build_main_exe(self):
        emu, env = self.emu, self.env
        H = emu.create_buffer(0x4000)
        emu.write_bytes(H, b"\0" * 0x4000)
        ent = (b'<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict>'
               b'<key>application-identifier</key><string>TEAMID.com.revolut.revolut</string>'
               + (b'<key>get-task-allow</key>\n\t<true/>' if env.get_task_allow else b'<key>get-task-allow</key><false/>')
               + b'</dict></plist>')
        cmds = b""
        def seg(name, vmaddr, vmsize, fileoff, filesize, prot):
            return struct.pack("<II16sQQQQIIII", 0x19, 72, name, vmaddr, vmsize, fileoff, filesize, prot, prot, 0, 0)
        TEXTVM = 0x100000000
        cmds += seg(b"__PAGEZERO", 0, 0x100000000, 0, 0, 0)
        cmds += seg(b"__TEXT", TEXTVM, 0x1000, 0, 0x1000, 5)
        cmds += seg(b"__LINKEDIT", TEXTVM + 0x1000, 0x3000, 0x1000, 0x3000, 1)
        cmds += struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x10000, env.cryptid, 0)   # LC_ENCRYPTION_INFO_64
        cmds += struct.pack("<IIII", 0x1D, 16, 0x1800, len(ent) + 8)                # LC_CODE_SIGNATURE
        hdr = struct.pack("<IiiIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 5, len(cmds), 0x00200085, 0)
        emu.write_bytes(H, hdr + cmds)
        emu.write_bytes(H + 0x1800, b"\xfa\xde\x71\x71" + struct.pack(">I", len(ent) + 8) + ent)
        self.main_hdr = H; self.main_slide = H - TEXTVM
        return H

    def _setup_images(self):
        emu = self.emu
        main = self._build_main_exe()
        # bundle images are listed as /var/containers/... (the standardized bundlePath form) so that
        # rasp_check_bundle_image_text_hash's prefix match selects them
        unpriv = lambda p: p[8:] if p.startswith("/private/var/") else p
        imgs = [(main, unpriv(self.exe_path), self.main_slide), (self.B, unpriv(self.fw_path), self.B)]
        for m in emu.modules:
            if m is self.mod: continue
            imgs.append((m.macho_info.image_header, m.path.replace(ROOT, "") if m.path.startswith(ROOT) else "/usr/lib/" + m.name,
                         m.base - m.macho_info.image_base))
        imgs += [(h, p, s) for (h, p, s) in self.env.extra_images(self)]
        if self.env.real_av:
            imgs += self.realav.image_list()
        self.images = imgs
        arr = emu.create_buffer(0x18 * (len(imgs) + 8))
        for k, (h, p, s) in enumerate(imgs):
            emu.write_u64(arr + 0x18 * k, h)
            emu.write_u64(arr + 0x18 * k + 8, emu.create_const_string(p))
            emu.write_u64(arr + 0x18 * k + 16, 0)
        notif = emu.create_buffer(0x20)
        emu.write_u32(notif, 0xD4200000 if self.env.brk_notifier else 0xD503237F)   # BRK #0 | PACIBSP
        emu.write_u32(notif + 4, 0xD65F03C0)
        aii = self.aii = emu.create_buffer(0x200)
        emu.write_bytes(aii, b"\0" * 0x200)
        emu.write_u32(aii, 17); emu.write_u32(aii + 4, len(imgs)); emu.write_u64(aii + 8, arr)
        emu.write_u64(aii + 0x10, notif)
        dyldm = emu.find_module("dyld") or emu.find_module("libdyld.dylib")
        emu.write_u64(aii + 0x20, dyldm.base if dyldm else main)
        # sharedCacheBaseAddress (+176): lowest system module
        emu.write_u64(aii + 176, min(m.base for m in emu.modules if m is not self.mod))

    # ------------------------------------------------------------ hooks for plumbing
    def mk_stub(self, n, data=False, ret=0):
        if n in self.stubs: return self.stubs[n]
        a = self.emu.create_buffer(0x100)
        self.emu.write_bytes(a, b"\0" * 0x100)
        if not data:
            self.emu.write_u32(a, 0xD2800000 | ((ret & 0xFFFF) << 5)); self.emu.write_u32(a + 4, 0xD65F03C0)
        self.stubs[n] = a; self.stubname[a] = n
        return a

    def pyfunc(self, name, fn):
        """Create a callable code address backed by a Python function fn(bench)->retval|None."""
        a = self.emu.create_buffer(8); self.emu.write_u32(a, 0xD65F03C0)
        def cb(uc, addr, size, ud):
            r = fn()
            if r is not None: self.emu.set_retval(r & 0xFFFFFFFFFFFFFFFF)
        self.emu.add_hook(a, cb)
        self.stubname[a] = name
        return a

    def _setup_base_hooks(self):
        emu, B, env = self.emu, self.B, self.env
        status = UC_ARM64_REG_X0 + BI.val("excl_status_reg")
        def excl(uc, a, s, u): uc.reg_write(status, 1)   # anti-emulation exclusive monitor probe
        emu.add_hook(B + S("excl_monitor_probe"), excl)
        fake = {}
        def my_dlopen(uc, a, s, u):
            try:
                p = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else None
            except UnicodeDecodeError:
                lr = emu.uc.reg_read(UC_ARM64_REG_LR)
                self.ev("dlopen_nonstring", arg=hex(emu.get_arg(0)), lr=self.sym(lr), x1=hex(emu.get_arg(1)))
                emu.set_retval(0); return
            base = None
            if p:
                try: base = emu.ios_os.dlopen(p)
                except Exception: base = None
            if base is None: base = fake.setdefault(p, emu.create_buffer(0x10))
            emu.set_retval(base)
        def my_dlsym(uc, a, s, u):
            n = emu.read_string(emu.get_arg(1))
            r = self.dlsym_override(n)
            if r is None:
                sym = emu.find_symbol("_" + n) or emu.find_symbol(n)
                if sym: r = sym.address
                elif n.startswith("Dobby"):
                    r = 0
                else:
                    r = self.mk_stub(n, data=n.startswith(("OBJC_", "_OBJC_", "k", "UI", "NS")) and not n[2:3].islower() and "(" not in n)
            if r: self.stubname.setdefault(r, n)
            if n.startswith("Dobby") or self.verbose: self.ev("dlsym", name=n, ret=hex(r))
            emu.set_retval(r)
        for slot, fn in ((BI.got_slot("dlopen"), my_dlopen), (BI.got_slot("dlsym"), my_dlsym)):
            t = emu.create_buffer(8); emu.write_u32(t, 0xD65F03C0)
            emu.add_hook(t, fn); emu.write_u64(B + slot, t)
        # libc dlsym too (used at runtime by detectors, e.g. Dobby / bootstrap_look_up / xpc)
        self.intercept("_dlsym", lambda uc, a, s, u: my_dlsym(uc, a, s, u))
        self.intercept("_dlopen", lambda uc, a, s, u: my_dlopen(uc, a, s, u))

        def my_task_info(uc, a, s, u):
            fl = emu.get_arg(1); out = emu.get_arg(2); cnt = emu.get_arg(3)
            if fl == 17:
                emu.write_u64(out, self.aii); emu.write_u64(out + 8, 0x200); emu.write_u32(out + 16, 1)
                if cnt: emu.write_u32(cnt, 5)
                return 0
            return 5
        self.intercept("_task_info", my_task_info)
        # dyld image APIs -> our image list
        self.intercept("__dyld_image_count", lambda *a: len(self.images))
        self.intercept("__dyld_get_image_header", lambda *a: self.images[emu.get_arg(0)][0] if emu.get_arg(0) < len(self.images) else 0)
        self.intercept("__dyld_get_image_vmaddr_slide", lambda *a: self.images[emu.get_arg(0)][2] if emu.get_arg(0) < len(self.images) else 0)
        names = {}
        def gin(*a):
            i = emu.get_arg(0)
            if i >= len(self.images): return 0
            if i not in names: names[i] = emu.create_const_string(self.images[i][1])
            return names[i]
        self.intercept("__dyld_get_image_name", gin)
        def reg_add_image(*a):
            cb = emu.get_arg(0); self.addimage_cbs.append(cb)
            self.ev("dyld_register_func_for_add_image", cb=hex(cb - B) if cb > B else hex(cb))
            return 0
        self.intercept("__dyld_register_func_for_add_image", reg_add_image)
        fw_name = emu.create_const_string(self.fw_path); exe_name = emu.create_const_string(self.exe_path)
        def my_dladdr(*a):
            addr, info = emu.get_arg(0), emu.get_arg(1)
            if B <= addr < B + IMAGE_END:
                emu.write_u64(info, fw_name); emu.write_u64(info + 8, B); emu.write_u64(info + 16, 0); emu.write_u64(info + 24, 0)
                return 1
            if self.main_hdr <= addr < self.main_hdr + 0x4000:
                emu.write_u64(info, exe_name); emu.write_u64(info + 8, self.main_hdr); emu.write_u64(info + 16, 0); emu.write_u64(info + 24, 0)
                return 1
            for m in emu.modules:
                if m.contains(addr):
                    emu.write_u64(info, emu.create_const_string(m.path.replace(ROOT, ""))); emu.write_u64(info + 8, m.macho_info.image_header)
                    emu.write_u64(info + 16, 0); emu.write_u64(info + 24, 0)
                    return 1
            own = self.realav.owner(addr) if self.env.real_av else None
            if own:
                emu.write_u64(info, emu.create_const_string(own[0])); emu.write_u64(info + 8, own[1])
                emu.write_u64(info + 16, 0); emu.write_u64(info + 24, 0)
                return 1
            return 0
        self.intercept("_dladdr", my_dladdr)
        def copy_class_names(*a):
            nm = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else ""
            outc = emu.get_arg(1)
            names = []
            if nm.endswith("ios_runtime") and "ios_runtime.framework" in nm:
                ca, cn = BI.section("__DATA,__objc_classlist")
                for p in range(B + ca, B + ca + cn, 8):
                    c = emu.read_u64(p); ro = emu.read_u64(c + 32) & ~7
                    names.append(emu.read_u64(ro + 0x18))
            self.ev("objc_copyClassNamesForImage", image=nm, n=len(names)) if self.verbose else None
            if outc: emu.write_u32(outc, len(names))
            if not names: return 0
            arr = emu.call_symbol("_malloc", 8 * (len(names) + 1))
            for i, n in enumerate(names): emu.write_u64(arr + 8 * i, n)
            emu.write_u64(arr + 8 * len(names), 0)
            return arr
        self.intercept("_objc_copyClassNamesForImage", copy_class_names)
        self.intercept("_dyld_image_header_containing_address",
                            lambda *a: B if B <= emu.get_arg(0) < B + IMAGE_END else 0)

    def intercept(self, name, fn):
        """Install fn as the implementation of symbol `name` (replaces Chomper's built-in hook if present)."""
        h = self.emu.hooks.get(name)
        if h is not None and h.__closure__:
            h.__closure__[0].cell_contents = fn
        else:
            self.emu.add_interceptor(name, fn)

    def dlsym_override(self, n):
        env = self.env
        if n.startswith("Dobby"):
            return self.mk_stub("dobby_" + n) if n in env.dobby_syms else 0
        if n == "MTLCreateSystemDefaultDevice":
            return self.pyfunc("MTLCreateSystemDefaultDevice", lambda: 0 if env.no_metal else self.new_objc("NSObject"))
        if n in ("realpath$DARWIN_EXTSN", "realpath"):
            return self.pyfunc(n, self.fake_realpath)
        if n == "task_threads":
            return self.pyfunc(n, self.fake_task_threads)
        if n == "thread_get_state":
            return self.pyfunc(n, self.fake_thread_get_state)
        if n == "vm_region_64":
            return self.pyfunc(n, self.fake_vm_region_64)
        if n == "vm_read_overwrite":
            return self.pyfunc(n, self.fake_vm_read_overwrite)
        if n == "bootstrap_look_up":
            return self.pyfunc("bootstrap_look_up", self.fake_bootstrap_look_up)
        if n == "pthread_from_mach_thread_np":
            return self.pyfunc("pthread_from_mach_thread_np", self.fake_pthread_from_mach)
        if n in env.dlsym_hooks:
            return self.pyfunc(n, lambda f=env.dlsym_hooks[n]: f(self))
        if n in self.ioreg_hooks:
            return self.pyfunc(n, lambda f=self.ioreg_hooks[n]: f(self))
        return None

    def new_objc(self, cls):
        emu = self.emu
        with emu.memory_scope() as mem:
            c = emu.call_symbol("_objc_getClass", mem.create_string(cls))
            sel = emu.call_symbol("_sel_registerName", mem.create_string("new"))
        return emu.call_symbol("_objc_msgSend", c, sel)

    # ---- controlled VM map for vm_region_64 / vm_read_overwrite (E7)
    def vm_regions(self):
        sa, sn = BI.section("__TEXT,__stubs")
        regs = [(self.main_hdr, 0x4000, 5), (self.B, (sa + sn + 0x3FFF) & ~0x3FFF, 5)]   # r-x up to the end of __stubs
        sysb = min(m.base for m in self.emu.modules if m is not self.mod)
        regs.append((sysb, 0x1000, 5))   # shared-cache text mapping starts with the cache header
        regs += [(a, n, 5) for (a, n) in self.env_regions]
        return sorted(regs)

    def fake_vm_region_64(self):
        emu = self.emu
        pa, ps, flavor, info, pcnt, pobj = [emu.get_arg(i) for i in range(1, 7)]
        addr = emu.read_u64(pa)
        for (a, n, prot) in self.vm_regions():
            if a + n > addr:
                emu.write_u64(pa, a); emu.write_u64(ps, n)
                emu.write_bytes(info, struct.pack("<IIIIIQIH", prot, 7, 1, 0, 0, 0, 0, 0))
                if pobj: emu.write_u32(pobj, 0)
                return 0
        return 1   # KERN_INVALID_ADDRESS

    def fake_vm_read_overwrite(self):
        emu = self.emu
        a, n, data, pout = [emu.get_arg(i) for i in range(1, 5)]
        try:
            emu.write_bytes(data, emu.read_bytes(a, n))
        except Exception:
            return 1
        if pout: emu.write_u64(pout, n)
        return 0

    def fake_realpath(self):
        emu = self.emu
        p = emu.read_string(emu.get_arg(0)); out = emu.get_arg(1)
        r = os.path.normpath(p)
        if r.startswith("/var/"): r = "/private" + r
        if not out: out = emu.call_symbol("_malloc", 1024)
        emu.write_string(out, r)
        return out

    def fake_task_threads(self):
        emu = self.emu
        arr = emu.call_symbol("_malloc", 16)
        emu.write_u32(arr, 0x1303); emu.write_u32(arr + 4, 0x1307)
        emu.write_u64(emu.get_arg(1), arr); emu.write_u32(emu.get_arg(2), 2)
        return 0

    def fake_thread_get_state(self):
        emu = self.emu
        th, flavor, st, pcnt = [emu.get_arg(i) for i in range(4)]
        if flavor != 15:
            return 4   # KERN_INVALID_ARGUMENT
        buf = bytearray(130 * 4)
        if th == 0x1307 and self.env.hw_bp == "bcr": struct.pack_into("<Q", buf, 128, 0x1E5)   # BCR0: E=1
        if th == 0x1307 and self.env.hw_bp == "wcr": struct.pack_into("<Q", buf, 384, 0x1F5)   # WCR0: E=1
        emu.write_bytes(st, bytes(buf))
        if pcnt: emu.write_u32(pcnt, 130)
        self.ev("thread_get_state", thread=hex(th), flavor=flavor, armed=self.env.hw_bp) if (self.env.hw_bp or self.verbose) else None
        return 0

    def fake_bootstrap_look_up(self):
        name = self.emu.read_string(self.emu.get_arg(1))
        cost = 120
        if self.env.tweak_timing and (name.startswith("lh:") or name.startswith("cy:")):
            cost = 400
        self.vclock += cost
        if self.emu.get_arg(2): self.emu.write_u32(self.emu.get_arg(2), 0)
        return 0x44C   # BOOTSTRAP_UNKNOWN_SERVICE

    def fake_pthread_from_mach(self):
        if self.env.injected_thread:
            return 0
        return self.emu.call_symbol("_pthread_self")

    # ------------------------------------------------------------ syscalls (raw SVCs + libc) with real carry semantics
    def _setup_syscalls(self):
        emu = self.emu
        h = emu.os.syscall_handler
        orig = h.handle_syscall
        bench = self
        def handle(no):
            fn = bench.sys_table.get(no)
            if fn is not None:
                r = fn()
                if r is not None:
                    err, val = r
                    nz = emu.uc.reg_read(UC_ARM64_REG_NZCV)
                    pc = emu.uc.reg_read(UC_ARM64_REG_PC)
                    if err and not (bench.B <= pc < bench.B + IMAGE_END):
                        # libc wrapper: chomper semantics (cerror path is not usable in chomper)
                        emu.os.set_errno(err)
                        emu.uc.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF); emu.uc.reg_write(UC_ARM64_REG_NZCV, nz & ~(1 << 29))
                    elif err:
                        emu.uc.reg_write(UC_ARM64_REG_X0, err); emu.uc.reg_write(UC_ARM64_REG_NZCV, nz | (1 << 29))
                    else:
                        emu.uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF); emu.uc.reg_write(UC_ARM64_REG_NZCV, nz & ~(1 << 29))
                    return
            return orig(no)
        h.handle_syscall = handle
        self.sys_table = {
            33: self.sys_access, 338: self.sys_stat, 340: self.sys_lstat, 202: self.sys_sysctl,
            274: self.sys_sysctlbyname, 347: self.sys_getfsstat64, 18: self.sys_getfsstat, 169: self.sys_csops,
            97: self.sys_socket, 104: self.sys_bind, 98: self.sys_connect, 466: self.sys_faccessat,
        }

    def pc_owner(self):
        lr = self.emu.uc.reg_read(UC_ARM64_REG_PC)
        return "rt+%#x" % (lr - self.B) if self.B <= lr < self.B + IMAGE_END else "libc"

    def vpath_exists(self, p):
        """Virtual FS decision: True/False, or None = fall back to the rootfs."""
        p2 = p.rstrip("/") or "/"
        if p2 in self.env.present or p in self.env.present: return True
        if p2 in self.env.absent or p in self.env.absent: return False
        return None

    def sys_access(self):
        p = self.emu.read_string(self.emu.get_arg(0))
        v = self.vpath_exists(p)
        self.ev("sys", name="access", path=p, by=self.pc_owner(), result=v) if (v is not None or self.verbose) else None
        if v is True: return (0, 0)
        if v is False: return (2, 0)
        return None

    def sys_faccessat(self):
        p = self.emu.read_string(self.emu.get_arg(1))
        v = self.vpath_exists(p)
        if v is True: return (0, 0)
        if v is False: return (2, 0)
        return None

    def _write_stat(self, buf, mode, uid=501, gid=501, size=0, nlink=1):
        st = bytearray(144)
        struct.pack_into("<iHHQIIi", st, 0, 0x1000002, mode, nlink, 0x1234, uid, gid, 0)
        struct.pack_into("<q", st, 96, size)
        self.emu.write_bytes(buf, bytes(st))

    def sys_stat(self, lstat=False):
        p = self.emu.read_string(self.emu.get_arg(0)); buf = self.emu.get_arg(1)
        if lstat and p in self.env.lstat_fail_fill:
            self._write_stat(buf, 0o120755, 0, 0)
            self.ev("sys", name="lstat", path=p, result="ENOENT but S_IFLNK written"); return (2, 0)
        if p in self.env.symlinks and lstat:
            self._write_stat(buf, 0o120755, 0, 0); self.ev("sys", name="lstat", path=p, result="symlink"); return (0, 0)
        norm = lambda x: (x[8:] if x.startswith("/private/") else x).rstrip("/")
        if norm(p) == norm(self.app_dir):
            uid = 0 if self.env.bundle_root_owned else 33
            self._write_stat(buf, 0o40755, uid, uid); self.ev("sys", name="stat", path=p, uid=uid, by=self.pc_owner()); return (0, 0)
        pb = self.env.preboot
        if pb and p.rstrip("/") == "/private/preboot/" + pb["hash"]:
            self._write_stat(buf, 0o40755, 0, 0, nlink=pb["nlink"])
            self.ev("sys", name="stat", path=p, nlink=pb["nlink"], by=self.pc_owner()); return (0, 0)
        v = self.vpath_exists(p)
        if v is True:
            self._write_stat(buf, 0o40755 if p.endswith("/") or "." not in p.split("/")[-1] else 0o100644, 0, 0)
            self.ev("sys", name="lstat" if lstat else "stat", path=p, result=True); return (0, 0)
        if v is False:
            if self.verbose: self.ev("sys", name="lstat" if lstat else "stat", path=p, result=False)
            return (2, 0)
        return None

    def sys_lstat(self):
        return self.sys_stat(lstat=True)

    def sys_csops(self):
        ua = self.emu.get_arg(2)
        f = 0x3301 | (0x10000000 if self.env.cs_debugged else 0)
        if ua: self.emu.write_u32(ua, f)
        return (0, 0)

    def sys_socket(self):
        self.ev("sys", name="socket", by=self.pc_owner(), args=[self.emu.get_arg(i) for i in range(3)])
        if self.env.allow_socket: return (0, 900)
        return (1, 0)   # EPERM: no network in the bench

    def sys_bind(self):
        self.ev("sys", name="bind", by=self.pc_owner(), result=self.env.bind_ok)
        return (0, 0) if self.env.bind_ok else (48, 0)   # EADDRINUSE

    def sys_connect(self):
        self.ev("sys", name="connect", by=self.pc_owner()); return (61, 0)

    # --- sysctl
    def sysctl_value(self, name):
        env = self.env
        if name in env.sysctl: return env.sysctl[name]
        return None

    def _sysctl_out(self, val, oldp, oldlenp):
        emu = self.emu
        if isinstance(val, int): data = struct.pack("<i", val) if -2**31 <= val < 2**31 else struct.pack("<q", val)
        elif isinstance(val, str): data = val.encode() + b"\0"
        else: data = val
        if oldlenp:
            cap = emu.read_u64(oldlenp)
            if oldp:
                if cap < len(data) and isinstance(val, (bytes, str)): data = data[:cap]
                emu.write_bytes(oldp, data)
            emu.write_u64(oldlenp, len(data))
        elif oldp:
            emu.write_bytes(oldp, data)

    def sys_sysctlbyname(self):
        emu = self.emu
        nm, nlen, oldp, oldlenp = emu.get_arg(0), emu.get_arg(1), emu.get_arg(2), emu.get_arg(3)
        name = emu.read_bytes(nm, nlen).split(b"\0")[0].decode(errors="replace") if nlen < 512 else emu.read_string(nm)
        v = self.sysctl_value(name)
        if v is not None:
            self.ev("sys", name="sysctlbyname", key=name, by=self.pc_owner(), val=v if not isinstance(v, bytes) else v[:8].hex())
            if v == "ENOENT": return (2, 0)
            if v == "EPERM": return (1, 0)
            self._sysctl_out(v, oldp, oldlenp); return (0, 0)
        if name.startswith("security.mac.amfi."):
            return (2, 0)
        return None

    def sys_sysctl(self):
        emu = self.emu
        mibp, cnt, oldp, oldlenp = emu.get_arg(0), emu.get_arg(1), emu.get_arg(2), emu.get_arg(3)
        mib = [emu.read_u32(mibp + 4 * i) for i in range(min(cnt, 8))]
        if mib[:2] == [1, 14] and len(mib) >= 4 and mib[2] == 1:    # KERN_PROC_PID
            kp = bytearray(648)
            flag = 0x4004 | (0x800 if self.env.p_traced else 0)
            struct.pack_into("<i", kp, 32, flag)                       # kp_proc.p_flag
            struct.pack_into("<i", kp, 40, mib[3])                     # p_pid
            self.ev("sys", name="sysctl", mib=mib[:4], by=self.pc_owner(), p_flag=hex(flag))
            self._sysctl_out(bytes(kp), oldp, oldlenp); return (0, 0)
        if mib[:2] == [0, 3]:                                          # name2oid
            newp, newlen = emu.get_arg(4), emu.get_arg(5)
            name = emu.read_bytes(newp, newlen).split(b"\0")[0].decode(errors="replace")
            oid = self.env.name2oid.get(name)
            self.ev("sys", name="sysctl.name2oid", key=name, by=self.pc_owner(), oid=oid)
            if oid is None: return (2, 0)
            self._sysctl_out(b"".join(struct.pack("<i", x) for x in oid), oldp, oldlenp); return (0, 0)
        if mib[:2] == [1, 65] and "kern.osversion" in self.env.sysctl:
            self._sysctl_out(self.env.sysctl["kern.osversion"], oldp, oldlenp); return (0, 0)
        return None

    # --- mounts
    def _statfs(self, fstype, onname, fromname, flags):
        # struct statfs (64-bit inode variant, 2168 bytes)
        b = bytearray(2168)
        struct.pack_into("<IiQQQQQ", b, 0, 4096, 4096, 1 << 20, 1 << 19, 1 << 19, 1 << 16, 1 << 15)
        struct.pack_into("<iiIIII", b, 48, 0x1000004, 0x1a, 0, 0x1a, flags, 0)   # fsid, owner, type, flags, fssubtype
        b[72:72 + len(fstype)] = fstype.encode()             # f_fstypename[16]
        b[88:88 + len(onname)] = onname.encode()             # f_mntonname[1024]
        b[1112:1112 + len(fromname)] = fromname.encode()     # f_mntfromname[1024]
        return bytes(b)

    def mounts(self):
        return [self._statfs(*m) for m in self.env.mount_table()]

    def sys_getfsstat64(self):
        emu = self.emu
        buf, size = emu.get_arg(0), emu.get_arg(1)
        ms = self.mounts()
        self.ev("sys", name="getfsstat", by=self.pc_owner(), n=len(ms)) if self.verbose else None
        if not buf: return (0, len(ms))
        n = min(len(ms), size // 2168)
        for i in range(n): emu.write_bytes(buf + 2168 * i, ms[i])
        return (0, n)
    sys_getfsstat = sys_getfsstat64

    # ------------------------------------------------------------ instrumentation
    def _ret_tramp(self):
        a = self.emu.create_buffer(8); self.emu.write_u32(a, 0xD65F03C0)
        def cb(uc, addr, size, ud):
            sp = uc.reg_read(UC_ARM64_REG_SP)
            while self.retstack:
                ent = self.retstack.pop()
                if ent[2] == sp or not self.retstack:
                    ent[3](ent)
                    uc.reg_write(UC_ARM64_REG_PC, ent[1]); uc.reg_write(UC_ARM64_REG_LR, ent[1])
                    return
            self.emu.crash("return trampoline: empty stack")
        self.emu.add_hook(a, cb)
        return a

    def hook_ret(self, addr, on_enter, on_ret):
        emu = self.emu; RT = self.rt
        def cb(uc, a, s, u):
            ctx = on_enter() if on_enter else None
            lr = uc.reg_read(UC_ARM64_REG_LR); sp = uc.reg_read(UC_ARM64_REG_SP)
            self.retstack.append([addr, lr, sp, lambda ent: on_ret(ctx)])
            uc.reg_write(UC_ARM64_REG_LR, RT)
        emu.add_hook(addr, cb)

    def _setup_instrumentation(self):
        emu, B = self.emu, self.B
        self.rt = self._ret_tramp()
        for off, (did, name) in DETECTORS.items():
            def ent(off=off): return {"x": [emu.get_arg(i) for i in range(3)]}
            def ret(ctx, off=off, did=did, name=name):
                r = emu.uc.reg_read(UC_ARM64_REG_X0)
                if did == "ENV-01" and ctx["x"][0]:
                    p = ctx["x"][0]
                    q = [emu.read_u64(p + 8 * i) for i in range(17)]
                    d = [emu.read_u32(p + 0x88 + 4 * i) for i in range(6)]
                    self.ev("env_metrics", regids=[hex(v) for v in q[:7]], counts_and_ids=[hex(v) for v in q[7:17]], flags_88_9c=d, ioreg_calls=self.ioreg.calls)
                if did in VOID_DETS: r = 0
                elif did in PTR_DETS: r = 0
                elif did in INVERTED_DETS: r = int((r & 0xFF) == 0)
                else: r &= 0xFFFFFFFF
                self.det_calls.setdefault(did, []).append((self.phase, r))
                self.ev("det", id=did, fn=name, ret=hex(r) if r < 2**63 else hex(r))
            self.hook_ret(B + off, ent, ret)
        for sym, nm in (("+[ckHZ7l5jOEM6SL3ZAN load]", "+[ckHZ load] (network hooks)"),
                        ("+[m2ldvCdrE5YiA1RV9aH2LXr load]", "+[m2ldv load] (WKWebView)"),
                        ("+[lR4RIvpUMpy5TaVsbOoglz10xfUpJE load]", "+[lR4R load] (NSURLConnection)"),
                        ("rasp_telemetry_init", "rasp_telemetry_init"), ("rasp_net_load_support_policy", "net_support_policy_load"),
                        ("dp_rebind_symbols_all_images", "dp_rebind_symbols_all_images"),
                        ("rasp_net_policyA_check_host", "net_policyA_check"), ("rasp_net_policyB_check_host", "net_policyB_check"),
                        ("rasp_net_resolve_and_probe_thread", "net_tls_probe"), ("rasp_net_report_event", "net_report")):
            if BI.has_sym(sym):
                emu.add_hook(B + S(sym), lambda uc, a, s, u, nm=nm: self.ev("net", fn=nm) if (self.env.net_trace or self.verbose) else None)
        emu.add_hook(B + S("rasp_swizzled_capturePhoto"), lambda uc, a, s, u: self.ev("F1_secure_capturePhoto", delegate=hex(emu.get_arg(3))))
        emu.add_hook(B + S("rasp_photo_proxy_forwardInvocation"), lambda uc, a, s, u: self.ev("F1_proxy_imp_entered"))
        self.hook_ret(B + S("rasp_jpeg_icc_profile_verify"), lambda: {"x": [emu.get_arg(i) for i in range(3)]},
                      lambda ctx: self.ev("F1_icc_check", args=[hex(v) for v in ctx["x"]], ret=hex(emu.uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF)))
        for off, nm in API_SETTERS.items():
            emu.add_hook(B + off, lambda uc, a, s, u, nm=nm: self.ev("api_set", what=nm, args=[hex(emu.get_arg(i)) for i in range(2)]))
        # event construction
        emu.add_hook(B + S("rasp_evt_build_simple"), lambda uc, a, s, u: self.ev("evt_build_simple", evt=emu.get_arg(0), args=[hex(emu.get_arg(i)) for i in range(1, 4)]))
        self.evt_objs = {}; self.last_evt = []
        def put_tag(uc, a, s, u):
            self.evt_objs.setdefault(emu.get_arg(0), []).append(emu.get_arg(1) & 0xFFFF)
            self.ev("evt_put_tag", evt=emu.get_arg(1) & 0xFFFF) if self.verbose else None
        def put_val(uc, a, s, u):
            self.evt_objs.setdefault(emu.get_arg(0), []).append("v%d" % (emu.get_arg(1) & 0xFFFFFFFF))
        def serialize(uc, a, s, u):
            self.last_evt = self.evt_objs.pop(emu.get_arg(0), [])
            self.ev("evt_serialize", content=self.last_evt)
        emu.add_hook(B + S("rasp_evt_put_tag"), put_tag)
        emu.add_hook(B + S("rasp_evt_put_value"), put_val)
        emu.add_hook(B + S("rasp_evt_serialize"), serialize)
        # reports
        def rep_ent():
            fl = emu.read_u32(B + G_THREAT_FLAGS)
            return {"flags": fl, "enforce": emu.get_arg(1), "blob": emu.get_arg(0)}
        def rep_ret(ctx):
            r = emu.uc.reg_read(UC_ARM64_REG_X0)
            code = next((c for m, c in FLAG_CODES if ctx["flags"] & m), None)
            self.ev("report_threat", flags_in=hex(ctx["flags"]), code=code, enforce=ctx["enforce"], evt=self.last_evt)
        self.hook_ret(B + S("rasp_report_threat"), rep_ent, rep_ret)
        emu.add_hook(B + S("rasp_report_threat_code"), lambda uc, a, s, u: self.ev("report_threat_code", args=[hex(emu.get_arg(i)) for i in range(3)], evt=self.last_evt))
        def sink(kind):
            def f(uc, a, s, u):
                self.ev("report_sink", sink=kind, args=[hex(emu.get_arg(i)) for i in range(3)])
                return 0
            return f
        emu.add_interceptor(B + S("rasp_report_sink_enforce"), sink("enforce"))
        emu.add_interceptor(B + S("rasp_report_sink_observe"), sink("observe"))
        def block(uc, a, s, u):
            self.ev("REACT_block_screen", last_error=emu.read_u32(B + G_LAST_ERROR)); return 0
        def wipe(uc, a, s, u):
            self.ev("REACT_wipe_container", stubbed=True, last_error=emu.read_u32(B + G_LAST_ERROR)); return 0
        emu.add_interceptor(B + S("rasp_react_show_block_screen"), block)
        emu.add_interceptor(B + S("rasp_react_wipe_app_container"), wipe)
        emu.add_hook(B + S("rasp_evt_seal"), lambda uc, a, s, u: self.ev("evt_seal"))
        # global writes
        watch = {G_THREAT_FLAGS: ("g_rasp_threat_flags", 4), G_API_BITS: ("g_rasp_api_state_bits", 8),
                 G_LAST_ERROR: ("g_rasp_last_error_code", 4), G_MONITOR_ENABLED: ("g_rasp_monitor_enabled", 1)}
        def mw(uc, access, addr, size, value, ud):
            for g, (n, sz) in watch.items():
                if g <= addr - B < g + sz:
                    old = int.from_bytes(emu.read_bytes(B + g, sz), "little")
                    sh = (addr - B - g) * 8
                    mask = ((1 << (size * 8)) - 1) << sh
                    new = (old & ~mask) | ((value << sh) & mask)
                    new &= (1 << (sz * 8)) - 1
                    if new != old:
                        pc = uc.reg_read(UC_ARM64_REG_PC) - B
                        self.ev("write", var=n, old=hex(old), new=hex(new), pc=hex(pc))
        lo = min(watch); hi = max(g + sz for g, (n, sz) in watch.items())
        emu.uc.hook_add(UC_HOOK_MEM_WRITE, mw, begin=B + lo, end=B + hi)
        # cntpct (timing side channel) -> virtual clock
        def cnt(uc, a, s, u):
            self.vclock += 3
            return self.vclock
        emu.add_interceptor(B + S("rasp_timestamp"), cnt)
        def ver_at_least(uc, a, s, u):
            want = (emu.get_arg(1), emu.get_arg(2), emu.get_arg(3))
            r = int(tuple(self.env.ios_ver) >= want)
            self.ev("isPlatformVersionAtLeast", want=want, ret=r) if self.verbose else None
            return r
        emu.add_interceptor(B + S("dp_isPlatformVersionAtLeast"), ver_at_least)
        for sc in self.env.post_instrument:
            sc(self)

    # ------------------------------------------------------------ fixups / boot
    def call(self, name, addr, *args):
        t = time.time(); self.phase = name
        try:
            self.retstack.clear()
            r = self.emu.call_address(self.B + addr, *args)
            print("%-16s ok    ret=%#x (%.1fs)" % (name, r, time.time() - t)); return r
        except Exception as e:
            if not hasattr(e, "__module__") or "chomper" not in type(e).__module__:
                import traceback; traceback.print_exc()
            bt = ""
            try: bt = " <- ".join(self.sym(x) for x in self.emu.backtrace()[:8])
            except Exception: pass
            pc = self.emu.uc.reg_read(UC_ARM64_REG_PC)
            if "Unknown reason at " in repr(e) or "interruption" in repr(e):
                import re
                mm = re.search(r"at ([\w.+-]+![0-9a-fx]+)", repr(e))
                if mm:
                    from symtool import resolve_dbg
                    try: pc = int(resolve_dbg(self.emu, None, mm.group(1), raw=True))
                    except Exception: pass
            c = self.crash_ctx
            if c:
                print("   PC=%s LR=%s chain=%s x=%s" % (self.sym(c["pc"]), self.sym(c["lr"]), c["fpchain"], [hex(v) for v in c["x"][:4]]))
                self.crash_ctx = None
            print("%-16s CRASH %s at %s bt=%s (%.1fs)" % (name, repr(e)[:200], self.sym(pc), bt, time.time() - t))
            self.ev("crash", fn=name, err=repr(e)[:200], pc=self.sym(pc))
            return None

    def fpchain(self, n=8):
        uc = self.emu.uc; fp = uc.reg_read(UC_ARM64_REG_FP); out = []
        for _ in range(n):
            try:
                lr = self.emu.read_u64(fp + 8); fp = self.emu.read_u64(fp)
            except Exception: break
            if not lr: break
            out.append(self.sym(lr))
        return " <- ".join(out)

    def static_fixups(self):
        emu, B = self.emu, self.B
        mat = static_material()
        pool = bytes.fromhex(mat["pool"])
        if emu.read_bytes(B + mat["pool_va"], len(pool)) != pool:
            emu.write_bytes(B + mat["pool_va"], pool); print("fixup: wrote decrypted __content1 -> __content2 pool")
        n = 0
        for sect, recs in mat["names"].items():
            for va, pt in recs:
                cur = emu.read_bytes(B + va, 2)
                if all(c in b"0123456789ABCDEF" for c in cur):
                    emu.write_bytes(B + va, bytes.fromhex(pt)); n += 1
        print("fixup: decoded %d ObjC hex names in place (__content7/__content8)" % n)

    def tlv_fixup(self):
        emu, B = self.emu, self.B
        stub = emu.create_buffer(0x20)
        for i, w in enumerate((0xF9400810, 0xF9400400, 0x8B100000, 0xD65F03C0)):   # ldr x16,[x0,#16]; ldr x0,[x0,#8]; add x0,x0,x16; ret
            emu.write_u32(stub + 4 * i, w)
        tls = emu.create_buffer(0x100); emu.write_bytes(tls, b"\0" * 0x100)
        ta, tn = BI.section("__DATA,__thread_vars")
        for d in range(B + ta, B + ta + tn, 0x18):
            emu.write_u64(d, stub); emu.write_u64(d + 8, tls)
        print("fixup: TLV descriptors -> static TLS block")

    def objc_class_fixup(self):
        emu, B = self.emu, self.B
        classes = set()
        for m in emu.modules:
            if m is self.mod: continue
            for y in m.symbols:
                if y.name.startswith(("_OBJC_CLASS_$_", "_OBJC_METACLASS_$_")): classes.add(y.address)
        nso = emu.find_symbol("_OBJC_CLASS_$_NSObject").address
        nsom = emu.find_symbol("_OBJC_METACLASS_$_NSObject").address
        ours = lambda p: B <= p < B + IMAGE_END
        ca, cn = BI.section("__DATA,__objc_classlist")
        for p in range(B + ca, B + ca + cn, 8):
            c = emu.read_u64(p); sup = emu.read_u64(c + 8)
            if not (sup in classes or ours(sup)):
                meta = emu.read_u64(c)
                emu.write_u64(c + 8, nso); emu.write_u64(meta + 8, nsom)
                print("fixup: class %#x: unresolved superclass %#x -> NSObject" % (c - B, sup))
        n = 0
        ra, rn = BI.section("__DATA,__objc_classrefs")
        for p in range(B + ra, B + ra + rn, 8):
            c = emu.read_u64(p)
            if c and not (c in classes or ours(c)):
                emu.write_u64(p, 0); n += 1
        print("fixup: %d unresolved classrefs -> nil" % n)

    def boot(self):
        for i in range(3):
            self.call("bootstrap%d" % i, S("dp_bootstrap_lazy_init"), 0x40)
            if self.emu.read_u8(self.B + G("g_bootstrap_done")): break
        self.phase = "fixups"
        self.static_fixups(); self.tlv_fixup(); self.objc_class_fixup()
        for sc in self.env.pre_objc: sc(self)
        self.emu.ios_os.init_objc(self.mod)
        print("fixup: objc map_images/load_images for ios_runtime")
        import fakes
        if self.env.real_av:
            import realav
            self.av = realav.RealAV(self)
        else:
            self.av = fakes.AVFake(self)
        self.av.install()
        if self.env.osversion_post_boot:
            self.env.sysctl["kern.osversion"] = self.env.osversion_post_boot
            self.env.sysctl["kern.osproductversion"] = ".".join(map(str, self.env.ios_ver))
        for sc in self.env.pre_init: sc(self)
        for f in INITFUNCS:
            self.call("init_%x" % f, f)

    def ticks(self, nslow=2, nfast=3):
        for sc in self.env.pre_ticks: sc(self)
        for i in range(nfast):
            self.call("fast_tick%d" % i, FAST_TICK, 0)
        for i in range(nslow):
            self.call("slow_tick%d" % i, SLOW_TICK, 0)
        for sc in self.env.post_ticks: sc(self)

    def summary(self):
        ev = self.events
        flags = [e for e in ev if e["kind"] == "write" and e["var"] == "g_rasp_threat_flags"]
        allbits = 0
        for e in flags: allbits |= int(e["new"], 16)
        api = 0
        for e in ev:
            if e["kind"] == "write" and e["var"] == "g_rasp_api_state_bits": api |= int(e["new"], 16)
        dets = {k: [hex(r) for (_, r) in v if r] for k, v in self.det_calls.items()}
        hits = sorted(k for k, v in dets.items() if v)
        evts = []
        for e in ev:
            if e["kind"] in ("report_threat", "report_threat_code"):
                for t in e.get("evt", []):
                    if isinstance(t, int) and t not in evts: evts.append(t)
            if e["kind"] == "evt_build_simple" and e["evt"] not in evts: evts.append(e["evt"])
        reports = [{"phase": e["phase"], "flags_in": e["flags_in"], "enforce": e["enforce"], "code": e["code"], "evt": e["evt"]}
                   for e in ev if e["kind"] == "report_threat"]
        codes = [{"phase": e["phase"], "args": e["args"], "evt": e["evt"]} for e in ev if e["kind"] == "report_threat_code"]
        reacts = [{"kind": e["kind"], "phase": e["phase"], "last_error": e.get("last_error")} for e in ev if e["kind"].startswith("REACT")]
        return {"scenario": self.scn_name, "threat_flag_bits_ever": hex(allbits), "api_bits_ever": hex(api),
                "detector_hits": hits, "detector_nonzero": {k: v for k, v in dets.items() if v},
                "detectors_called": sorted(self.det_calls), "evt_ids": evts, "reports": reports, "report_codes": codes,
                "reactions": reacts, "crashes": [e for e in ev if e["kind"] == "crash"],
                "last_error": self.emu.read_u32(self.B + G_LAST_ERROR)}


def run_one(name, verbose=False, nslow=2, nfast=3, out=None):
    t = time.time()
    b = Bench(name, verbose)
    print("=== scenario %s: %s" % (name, SCENARIOS[name]["desc"]))
    b.boot()
    b.ticks(nslow, nfast)
    s = b.summary(); s["seconds"] = round(time.time() - t, 1)
    print(json.dumps({k: v for k, v in s.items() if k != "crashes"}, indent=1))
    if out:
        json.dump({"summary": s, "events": b.events}, open(out, "w"), indent=1, default=str)
    return s


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", default="clean")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--ticks-slow", type=int, default=2)
    ap.add_argument("--ticks-fast", type=int, default=3)
    ap.add_argument("--json")
    ap.add_argument("--jobs", type=int, default=4)
    ap.add_argument("--only")
    ap.add_argument("-v", action="store_true")
    a = ap.parse_args()
    if a.list:
        for k, v in SCENARIOS.items(): print("%-22s %s" % (k, v["desc"]))
        sys.exit(0)
    if a.all:
        os.makedirs(dpenv.work("bench_runs"), exist_ok=True)
        todo = [k for k in SCENARIOS if not a.only or k in a.only.split(",")]
        procs = []
        while todo or procs:
            while todo and len(procs) < a.jobs:
                k = todo.pop(0); o = dpenv.work("bench_runs", k + ".json")
                print(">>>", k, flush=True)
                procs.append(subprocess.Popen([sys.executable, __file__, "--scenario", k, "--json", o,
                                "--ticks-slow", str(a.ticks_slow), "--ticks-fast", str(a.ticks_fast)],
                               stdout=open(dpenv.work("bench_runs", k + ".log"), "w"), stderr=subprocess.STDOUT))
            time.sleep(1)
            procs = [p for p in procs if p.poll() is None]
        import report; report.main()
        sys.exit(0)
    run_one(a.scenario, a.v, a.ticks_slow, a.ticks_fast, a.json)
