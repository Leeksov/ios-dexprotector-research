#!/usr/bin/env python3
"""Static decoder for DexProtector-iOS (ios_runtime) obfuscated ObjC names.

Usage: objc_names.py <ios_runtime binary> [decrypted __content9 (whitebox tables)] [-o out.json]

Scheme (recovered from dp_bootstrap_lazy_init, runs from the interposed malloc hook,
i.e. before libobjc map_images):
  * Real ObjC strings live in the virtual sections __DATA7,__content7 (selector /
    method / property / ivar / protocol names) and __DATA8,__content8 (class /
    category / protocol names) as NUL-separated UPPERCASE-HEX strings. All selrefs,
    method lists, class_ro names etc. point there. The __objc_methname /
    __objc_classname bytes are random-letter filler of identical length.
  * key  = WBAES(blob@0x1BCAF8, 16 bytes) via sub_A6DA4 (white-box AES; tables =
           decrypted __content9, pointer stored at qword_1BCF10).
           -> 4b7f9173f3e3247d9bee20455450d2be for this build.
  * per string #i (0-based index in its section, stop at first empty string):
        hex-decode in place, then AES-128-CTR (mbedtls_aes_crypt_ctr, sub_10F5A8)
        counter block = vtab_hdr[4:12] || tag || i (3 bytes BE) || 00000000
        vtab_hdr = virtual-section table at 0xBC0000 (first 8 bytes after the u32 size)
        tag = 7 for __content7, 8 for __content8.
    Plaintext includes the trailing NUL. Then bootstrap re-registers every selref
    (selref = sel_registerName(selref)) at 0x84CA4.
"""
import sys, struct, json, os
from Crypto.Cipher import AES

KEY_BLOB_VA = 0x1BCAF8
WB_PTR_VA = 0x1BCF10
WB_FUNC = 0xA6DA4
FALLBACK_KEY = bytes.fromhex('4b7f9173f3e3247d9bee20455450d2be')

def load(path):
    import lief
    b = lief.parse(path)
    raw = open(path, 'rb').read()
    segs = [(s.name, s.virtual_address, s.virtual_size, s.file_offset, s.file_size) for s in b.segments]
    return raw, segs

def va2off(segs, va):
    for n, v, vs, fo, fs in segs:
        if v <= va < v + fs: return fo + va - v
    raise ValueError(hex(va))

def vtable(raw, segs, base=0xBC0000):
    o = va2off(segs, base)
    hdr = raw[o:o + 36]
    ents = {}
    for i in range(16):
        e = raw[o + 36 + i * 44: o + 36 + (i + 1) * 44]
        sect = e[16:32].rstrip(b'\0').decode()
        if not sect: break
        ents[sect] = (e[:16].rstrip(b'\0').decode(), struct.unpack('<Q', e[32:40])[0], struct.unpack('<I', e[40:44])[0])
    return hdr, ents

def wb_key(raw, segs, tables):
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM
    from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_X0, UC_ARM64_REG_X1,
                                     UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_CPACR_EL1)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for n, v, vs, fo, fs in segs:
        if n == '__LINKEDIT' or vs == 0: continue
        lo = v & ~0xfff; hi = (v + vs + 0xfff) & ~0xfff
        mu.mem_map(lo, hi - lo); mu.mem_write(v, raw[fo:fo + fs])
    T = 0x40000000; sz = (len(tables) + 0xfff) & ~0xfff
    mu.mem_map(T, sz); mu.mem_write(T, tables)
    mu.mem_write(WB_PTR_VA, struct.pack('<Q', T))
    S = 0x50000000; mu.mem_map(S, 0x100000)
    RET = 0x60000000; mu.mem_map(RET, 0x1000); mu.mem_write(RET, b'\xc0\x03\x5f\xd6')
    out = S + 0x100
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    for r, v in ((UC_ARM64_REG_SP, S + 0xF0000), (UC_ARM64_REG_LR, RET), (UC_ARM64_REG_X0, 0),
                 (UC_ARM64_REG_X1, KEY_BLOB_VA), (UC_ARM64_REG_X2, out), (UC_ARM64_REG_X3, 16)):
        mu.reg_write(r, v)
    mu.emu_start(WB_FUNC, RET, timeout=60 * 1000000)
    return bytes(mu.mem_read(out, 16))

def decode_section(raw, segs, va, size, prefix8, tag, key):
    o = va2off(segs, va)
    data = raw[o:o + size]
    res = []; off = 0; idx = 0
    while off < len(data):
        e = data.index(b'\0', off) if b'\0' in data[off:] else len(data)
        h = data[off:e]
        if not h: break
        ct = bytes.fromhex(h.decode())
        ctr = prefix8 + bytes([tag]) + idx.to_bytes(3, 'big') + b'\0' * 4
        pt = AES.new(key, AES.MODE_CTR, nonce=b'', initial_value=ctr).decrypt(ct)
        ok = pt.endswith(b'\0') and b'\0' not in pt[:-1]
        res.append({'va': hex(va + off), 'index': idx, 'hex': h.decode(), 'name': pt[:-1].decode('latin1'), 'ok': ok})
        off = e + 1; idx += 1
    return res

def main():
    args = [a for a in sys.argv[1:] if not a.startswith('-o')]
    out = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'objc_names.json')
    if '-o' in sys.argv: out = sys.argv[sys.argv.index('-o') + 1]; args = [a for a in args if a != out]
    raw, segs = load(args[0])
    hdr, ents = vtable(raw, segs)
    prefix8 = hdr[4:12]
    key = None
    if len(args) > 1:
        try: key = wb_key(raw, segs, open(args[1], 'rb').read()); print('key (white-box AES emulated):', key.hex())
        except Exception as ex: print('wb emulation failed:', ex)
    if key is None: key = FALLBACK_KEY; print('key (hardcoded, derived once via emulation):', key.hex())
    result = {'key': key.hex(), 'ctr_prefix': prefix8.hex(), 'sections': {}}
    flat = {}
    for sect, tag in (('__content7', 7), ('__content8', 8)):
        seg, va, size = ents[sect]
        r = decode_section(raw, segs, va, size, prefix8, tag, key)
        result['sections'][sect] = r
        for x in r: flat[x['hex']] = x['name']
        print(sect, hex(va), 'strings', len(r), 'ok', sum(x['ok'] for x in r))
    result['map'] = flat
    json.dump(result, open(out, 'w'), indent=1)
    print('wrote', out, len(flat), 'names')

if __name__ == '__main__':
    main()
