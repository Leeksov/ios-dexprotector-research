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
  * key  = WB-1(blobs["objc_names"], 16 bytes) via the white-box routine
           (symbols["wb_aes_cbc_decrypt"]; tables = decrypted __content9, pointer in
           data["wb_table_ptr"]); 4b7f9173f3e3247d9bee20455450d2be for build 20261106-202612031342.
  * per string #i (0-based index in its section, stop at first empty string):
        hex-decode in place, then AES-128-CTR (mbedtls_aes_crypt_ctr, sub_10F5A8)
        counter block = vtab_hdr[4:12] || tag || i (3 bytes BE) || 00000000
        vtab_hdr = virtual-section table at the start of __DATA0,__content0 (8 bytes after the u32 size)
        tag = 7 for __content7, 8 for __content8.
    Plaintext includes the trailing NUL. Then the bootstrap re-registers every selref
    (selref = sel_registerName(selref)).
"""
import sys, struct, json, os
from Crypto.Cipher import AES

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "locate"))
import dpbuild
from macho import MachO


def load(path):
    m = MachO(open(path, 'rb').read())
    return m.d, m


def va2off(m, va):
    return m.va2off(va)


def vtable(m):
    """Virtual section table (start of __DATA0,__content0): 36-byte header, then 44-byte entries."""
    base, _, ents = m.vtable()
    return m.read(base, 36), {k: v for k, v in ents.items()}


def wb_key(m, bi, tables):
    from uemu import WhiteBox
    wb = WhiteBox(m, tables, bi.sym('wb_aes_cbc_decrypt'), bi.data('wb_table_ptr'), imports=bi.imports)
    va, n = bi.blob('objc_names')
    return wb.dec_va(va, n)

def decode_section(raw, m, va, size, prefix8, tag, key):
    o = va2off(m, va)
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
    raw, m = load(args[0])
    bi = dpbuild.for_binary(args[0])
    hdr, ents = vtable(m)
    prefix8 = hdr[4:12]
    key = None
    if len(args) > 1:
        try: key = wb_key(m, bi, open(args[1], 'rb').read()); print('key (white-box AES emulated):', key.hex())
        except Exception as ex: print('wb emulation failed:', ex)
    if key is None and 'objc_names' in bi.keys:
        key = bi.keys['objc_names']; print('key (from the build file, located by white-box emulation):', key.hex())
    if key is None: raise SystemExit('no ObjC name key: pass the decrypted __content9 tables')
    result = {'key': key.hex(), 'ctr_prefix': prefix8.hex(), 'sections': {}}
    flat = {}
    for sect, tag in (('__content7', 7), ('__content8', 8)):
        seg, va, size = ents[sect]
        r = decode_section(raw, m, va, size, prefix8, tag, key)
        result['sections'][sect] = r
        for x in r: flat[x['hex']] = x['name']
        print(sect, hex(va), 'strings', len(r), 'ok', sum(x['ok'] for x in r))
    result['map'] = flat
    json.dump(result, open(out, 'w'), indent=1)
    print('wrote', out, len(flat), 'names')

if __name__ == '__main__':
    main()
