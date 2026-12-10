#!/usr/bin/env python3
"""Run ios_runtime bootstrap + InitFuncs under Chomper; capture GOT, sub_1352A4 strings."""
import sys, json, logging, struct, traceback
from chomper import Chomper
from chomper.const import ARCH_ARM64, OS_IOS
from unicorn.arm64_const import UC_ARM64_REG_X10, UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_LR

BIN = sys.argv[1]
OUT = sys.argv[2]
sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.dirname(__import__("os").path.abspath(__file__))))
import dpenv
ROOT = dpenv.ROOTFS
logging.basicConfig(level=logging.WARNING)
log = logging.getLogger("run")

emu = Chomper(arch=ARCH_ARM64, os_type=OS_IOS, rootfs_path=ROOT, logger=log)
mod = emu.load_module(BIN, exec_init_array=False, exec_objc_init=False)
B = mod.base
print("base %x" % B)
res = {"base": B, "strdec": [], "runs": [], "got": {}}

# anti-emulation: exclusive-monitor probe (LDAXR; STR same addr; STLXR) -> real HW: STLXR fails
def excl(uc, addr, size, ud): uc.reg_write(UC_ARM64_REG_X10, 1)
emu.add_hook(B + 0x8AF14, excl)

# own dlopen/dlsym for this module (system dlopen in chomper can't load libSystem.B / UIKit)
fake = {}; stubs = {}; stubname = {}
def mk_stub(n, data=False):
    if n in stubs: return stubs[n]
    a = emu.create_buffer(0x100)
    if not data:
        emu.write_u32(a, 0xD2800000)      # mov x0,#0
        emu.write_u32(a + 4, 0xD65F03C0)  # ret
    stubs[n] = a; stubname[a] = n
    return a
def my_dlopen(uc, addr, size, ud):
    path = emu.read_string(emu.get_arg(0)) if emu.get_arg(0) else None
    base = None
    if path:
        try: base = emu.ios_os.dlopen(path)
        except Exception: base = None
    if base is None:
        base = fake.setdefault(path, emu.create_buffer(0x10))
    emu.set_retval(base)
def my_dlsym(uc, addr, size, ud):
    n = emu.read_string(emu.get_arg(1))
    sym = emu.find_symbol("_" + n) or emu.find_symbol(n)
    if sym: a = sym.address; stubname.setdefault(a, n)
    else: a = mk_stub(n, data=n.startswith(("OBJC_", "_OBJC_", "k", "UI", "NS")) and not n[2:3].islower() and "(" not in n)
    stubname[a] = n
    emu.set_retval(a)
for slot, fn in ((0x1B43D8, my_dlopen), (0x1B43E0, my_dlsym)):
    t = emu.create_buffer(8); emu.write_u32(t, 0xD65F03C0)
    emu.add_hook(t, fn)
    emu.write_u64(B + slot, t)

# task_info(TASK_DYLD_INFO=17): fake dyld_all_image_infos (notification -> clean prologue, not a hook trampoline)
notif = emu.create_buffer(0x20); emu.write_u32(notif, 0xD503237F); emu.write_u32(notif + 4, 0xD65F03C0)  # pacibsp; ret
imgarr = emu.create_buffer(0x18 * 64)
mods = emu.modules
for k, m in enumerate(mods[:64]):
    emu.write_u64(imgarr + 0x18 * k, m.base)
    emu.write_u64(imgarr + 0x18 * k + 8, emu.create_const_string("/" + m.name))
aii = emu.create_buffer(0x200)
emu.write_u32(aii, 17); emu.write_u32(aii + 4, min(len(mods), 64)); emu.write_u64(aii + 8, imgarr)
emu.write_u64(aii + 0x10, notif)
dyldm = emu.find_module("dyld") or emu.find_module("libdyld.dylib")
emu.write_u64(aii + 0x20, dyldm.base if dyldm else mods[0].base)
def my_task_info(uc, addr, size, ud):
    flavor = emu.get_arg(1); out = emu.get_arg(2); cnt = emu.get_arg(3)
    if flavor == 17:
        emu.write_u64(out, aii); emu.write_u64(out + 8, 0x200); emu.write_u32(out + 16, 1)
        if cnt: emu.write_u32(cnt, 5)
        return 0
    return 5
emu.add_interceptor("_task_info", my_task_info)

res["secdec"] = []
dpend = {}
def dec_enter(uc, addr, size, ud):
    a = [emu.get_arg(i) for i in range(6)]
    dpend["c"] = (a, uc.reg_read(UC_ARM64_REG_LR))
def dec_ret(uc, addr, size, ud):
    a, lr = dpend.pop("c")
    src = a[1] - B; n = a[3]
    fn = OUT + ".sec_%x.bin" % (src - 4)
    try: open(fn, "wb").write(emu.read_bytes(a[4], n))
    except Exception as e: fn = repr(e)
    res["secdec"].append({"src": "%x" % (src - 4), "n": n, "caller": "%x" % (lr - B), "file": fn})
    print("  section decrypt from %x n=%x caller=%x" % (src - 4, n, lr - B))
emu.add_hook(B + 0x81EB8, dec_enter, return_callback=dec_ret)

pend = {}
def sd_enter(uc, addr, size, ud):
    a0 = uc.reg_read(UC_ARM64_REG_X0); a1 = uc.reg_read(UC_ARM64_REG_X1); a2 = uc.reg_read(UC_ARM64_REG_X2)
    lr = uc.reg_read(UC_ARM64_REG_LR)
    pend["cur"] = (a0, a1, a2, lr, emu.read_bytes(a0, 8 + min(a2, 256)))
def sd_ret(uc, addr, size, ud):
    a0, a1, a2, lr, blob = pend.pop("cur", (0, 0, 0, 0, b""))
    try: out = emu.read_bytes(a1, min(a2, 512))
    except Exception: out = b""
    res["strdec"].append({"blob": "%x" % (a0 - B), "len": a2, "out": out.hex(), "caller": "%x" % (lr - B), "blob_rt": blob.hex()})
emu.add_hook(B + 0x1352A4, sd_enter, return_callback=sd_ret)

def run(name, addr, *args):
    try:
        r = emu.call_address(addr, *args)
        res["runs"].append([name, "ok", r])
    except Exception as e:
        res["runs"].append([name, "crash", repr(e)[:300]])
    print(name, res["runs"][-1][1], len(res["strdec"]))

for i in range(3):
    run("boot%d" % i, B + 0x848C4, 0x40)
    if emu.read_u8(B + 0x1BCEF8): break

SECS = {"cstring": (0x19B810, 0x1A25C0), "objc_methname": (0x1A9610, 0x1AB7FB), "objc_classname": (0x1AB7FB, 0x1AB96B),
        "objc_methtype": (0x1AB96B, 0x1AC508), "const_text": (0x1A25C0, 0x1A9610), "data_const": (0x1B4838, 0x1B9A70),
        "objc_selrefs": (0x1BBC38, 0x1BC3D8), "cfstring": (0x1B9A70, 0x1BA190), "content": (0xBC0000, 0xD20000)}
for n, (lo, hi) in SECS.items():
    open(OUT + ".post_%s.bin" % n, "wb").write(emu.read_bytes(B + lo, hi - lo))
GOT = B + 0x1B4000
vals = [emu.read_u64(GOT + 8 * i) for i in range(0x7E8 // 8)]
for i, v in enumerate(vals):
    res["got"]["%x" % (0x1B4000 + 8 * i)] = stubname.get(v) or (emu.debug_symbol(v) if v else None)
print("GOT filled:", sum(1 for v in vals if v), "/", len(vals))

for f in [0x3cfac, 0x36308, 0x3f43c, 0x48758, 0x48884, 0x754ac, 0x75a74, 0x76cac, 0x15a6a0, 0x199e38]:
    run("init_%x" % f, B + f)

res["pool_rt"] = emu.read_bytes(B + 0xBCC000, 0x8000).hex()
json.dump(res, open(OUT, "w"), indent=0)
print("strdec captured:", len(res["strdec"]))
