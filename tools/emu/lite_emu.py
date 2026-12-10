"""Minimal unicorn harness for ios_runtime (image base 0).

Loads the Mach-O segments straight from DP_BIN. With patched=True the IDB
deobfuscation patch log (data/idb/patches.json, big-endian words) is applied,
so code runs exactly as it reads in the deobfuscated IDB (analysed build only).
GOT slots are pointed at named RET stubs (names from the build file's GOT map
and dyld binds); a few libc functions are modelled, every other import call is
logged.
"""
import json, struct, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dpenv, dpbuild
from unicorn import *
from unicorn.arm64_const import *

def load_segments(path):
    d = open(path, 'rb').read()
    ncmds = struct.unpack_from('<I', d, 16)[0]; off = 32; segs = []
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from('<II', d, off)
        if cmd == 0x19:
            vm, vs, fo, fs = struct.unpack_from('<QQQQ', d, off + 24)
            segs.append((vm, vs, d[fo:fo + min(fs, vs)]))
        off += sz
    return segs

class Emu:
    def __init__(s, patched=False, binpath=None):
        binpath = binpath or dpenv.BIN
        s.bi = bi = dpbuild.for_binary(binpath)
        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM); s.uc = uc
        end = (bi.image_end + 0xFFFF) & ~0xFFFF
        uc.mem_map(0, end)
        for vm, vs, b in load_segments(binpath):
            if vm < end and b: uc.mem_write(vm, b[:end - vm])
        if patched:
            if os.path.abspath(bi.path) != os.path.abspath(dpbuild.DEFAULT):
                raise ValueError("patches.json belongs to build %s" % dpbuild.DEFAULT_ID)
            for e in json.load(open(dpenv.data('idb', 'patches.json'))):
                uc.mem_write(int(e['ea'], 16), int(e['new'], 16).to_bytes(4, 'little'))
        uc.mem_map(0x70000000, 0x100000)    # stack
        uc.mem_map(0x60000000, 0x1000000)   # heap/data
        uc.mem_map(0x50000000, 0x10000)     # import stubs
        s.heap = 0x60800000; s.calls = []; s.names = {}
        ga, gn = bi.got
        got = dict(bi.got_map); got.update({k: v for k, v in bi.bound.items() if ga <= k < ga + gn})
        for k, v in got.items():
            stub = 0x50000000 + (k - ga) * 2
            uc.mem_write(stub, struct.pack('<I', 0xd65f03c0))
            uc.mem_write(k, struct.pack('<Q', stub)); s.names[stub] = v
        uc.hook_add(UC_HOOK_CODE, s.hk, begin=0x50000000, end=0x5000ffff)
        uc.mem_write(bi.got_slot('__stack_chk_guard'), struct.pack('<Q', 0x60000ff0))
    def r(s, i): return s.uc.reg_read(UC_ARM64_REG_X0 + i)
    def cstr(s, a, n=4096): return bytes(s.uc.mem_read(a, n).split(b'\0')[0])
    def malloc(s, n):
        a = s.heap; s.heap += (n + 15) & ~15 or 16; return a
    def hk(s, uc, addr, size, ud):
        n = s.names.get(addr, '?'); x = [s.r(i) for i in range(4)]; ret = 0
        if n == 'malloc': ret = s.malloc(x[0])
        elif n == 'calloc': ret = s.malloc(x[0] * x[1]); uc.mem_write(ret, b'\0' * (x[0] * x[1]))
        elif n in ('memcpy', 'memmove'):
            if x[2]: uc.mem_write(x[0], bytes(uc.mem_read(x[1], x[2])))
            ret = x[0]
        elif n == 'memset': uc.mem_write(x[0], bytes([x[1] & 0xff]) * x[2]); ret = x[0]
        elif n == 'bzero': uc.mem_write(x[0], b'\0' * x[1])
        elif n == 'strncpy':
            src = s.cstr(x[1], x[2] + 1)[:x[2]]; uc.mem_write(x[0], src + b'\0' * (x[2] - len(src))); ret = x[0]
        elif n == 'strlen': ret = len(s.cstr(x[0]))
        elif n == 'strnlen': ret = min(len(s.cstr(x[0], x[1] + 1)), x[1])
        elif n == 'strndup':
            b = s.cstr(x[0], x[1] + 1)[:x[1]]; ret = s.malloc(len(b) + 1); uc.mem_write(ret, b + b'\0')
        elif n != 'free': s.calls.append((n, hex(uc.reg_read(UC_ARM64_REG_LR))))
        if n != 'free': s.calls.append((n, [hex(v) for v in x]))
        uc.reg_write(UC_ARM64_REG_X0, ret)
    def call(s, fn, args, maxi=50000000):
        uc = s.uc
        for i, a in enumerate(args): uc.reg_write(UC_ARM64_REG_X0 + i, a)
        uc.reg_write(UC_ARM64_REG_SP, 0x700f0000); uc.reg_write(UC_ARM64_REG_X29, 0)
        uc.reg_write(UC_ARM64_REG_LR, 0x5000fff0)
        uc.mem_write(0x5000fff0, struct.pack('<I', 0xd65f03c0))
        uc.emu_start(fn, 0x5000fff0, count=maxi)
        return uc.reg_read(UC_ARM64_REG_X0)
