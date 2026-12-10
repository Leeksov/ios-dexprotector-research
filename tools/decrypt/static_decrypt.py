#!/usr/bin/env python3
"""Static decryptor for DexProtector iOS runtime (ios_runtime) virtual sections.

Usage: static_decrypt.py <ios_runtime binary> <outdir>

Reads only the Mach-O file. Produces:
  content10.bin   AES-128-GCM plaintext of __content10 (import table)      [pure python]
  content9_l1.bin AES-128-GCM plaintext of __content9 (= white-box AES tables, 1,257,488 B) [pure python]
  content11.bin   AES-128-CTR plaintext of __content11 (runtime config TLV) [needs WB-AES: emulated with unicorn]
  content11.txt   parsed TLV
  content10.txt   parsed import records
  wb_keys.txt     white-box outputs for the three wrapped keys at 0x1BCAF8/0x1BCB08/0x1BCB48
  content1.bin    AES-128-CTR(key=WB(0x1BCB08)) plaintext of __content1 = the REAL __content2 string pool
                  (runtime decrypts __content1 over __content2; on-disk __content2 is a letters-only decoy)
  content7.txt / content8.txt  hex strings -> AES-128-CTR(key=WB(0x1BCAF8)) (ObjC selector / class names)
  strings.tsv     decoy_string_decrypt (0x1352A4) call sites, decrypted against the real pool
                  (needs strsites.json = [[callsite, func_start, func_name, blob_va], ...] exported from IDA)

Scheme (see report):
  ikm  = bytes of section (__TEXT,__text)  (found by java-hash*31 of 16-byte seg/sect names)
  prk  = HMAC-SHA256(salt = 32 bytes @VA 0x1BCB18, ikm)                 (HKDF-Extract, mbedTLS md type 9 = SHA-256)
  key  = HMAC-SHA256(prk, info || 0x01)[:16]                            (HKDF-Expand, L=16, 1-byte info)
         info = 0x44 ('D') for __content10, 0x57 ('W') for __content9
  blob = u32 total_len | iv[12] | ct[total_len-28] | tag[16]           (mbedtls_gcm, AES-128, no AAD)
"""
import hashlib, hmac, os, struct, sys
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

SALT_VA = 0x1BCB18
INFO = {"__content10": 0x44, "__content9": 0x57}
WB_FUNC = 0xA6DA4          # white-box AES-128 decrypt, ECB over n bytes, tables ptr in qword 0x1BCF10
WB_TABLE_PTR = 0x1BCF10
WRAPPED = {0x1BCB48: 32, 0x1BCB08: 16, 0x1BCAF8: 16}


def java_hash16(name):
    v = 0
    for c in name.encode().ljust(16, b"\0")[:16]:
        v = (v * 31 + c) & 0xFFFFFFFF
    return v


class MachO:
    def __init__(self, data):
        self.d = data
        self.segs, self.sects = [], []
        n = struct.unpack_from("<I", data, 16)[0]
        off = 32
        for _ in range(n):
            cmd, sz = struct.unpack_from("<II", data, off)
            if cmd == 0x19:
                name = data[off + 8:off + 24].rstrip(b"\0").decode()
                vm, vs, fo, fs = struct.unpack_from("<QQQQ", data, off + 24)
                self.segs.append((name, vm, vs, fo, fs))
                ns = struct.unpack_from("<I", data, off + 64)[0]
                for i in range(ns):
                    s = off + 72 + 80 * i
                    sect = data[s:s + 16].rstrip(b"\0").decode()
                    seg = data[s + 16:s + 32].rstrip(b"\0").decode()
                    addr, size = struct.unpack_from("<QQ", data, s + 32)
                    self.sects.append((seg, sect, addr, size))
            off += sz

    def va2off(self, va):
        for name, vm, vs, fo, fs in self.segs:
            if vm <= va < vm + fs and fs:
                return va - vm + fo
        raise ValueError(hex(va))

    def read(self, va, n):
        o = self.va2off(va)
        return self.d[o:o + n]

    def section(self, seg, sect):
        hs, hc = java_hash16(seg), java_hash16(sect)
        for sg, sc, a, s in self.sects:
            if java_hash16(sg) == hs and java_hash16(sc) == hc:
                return a, s
        raise KeyError(seg + "," + sect)

    def vsections(self):
        """Virtual section table at start of __DATA0,__content0: u32 size, 8-byte nonce, then 0x2C-byte entries
        {segname[16], sectname[16], u64 addr, u32 size} starting at +0x24."""
        base, _ = self.section("__DATA0", "__content0")
        total = struct.unpack("<I", self.read(base, 4))[0]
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
        return out


def hkdf_key(m, info):
    ta, ts = m.section("__TEXT", "__text")
    prk = hmac.new(m.read(SALT_VA, 32), m.read(ta, ts), hashlib.sha256).digest()
    return hmac.new(prk, bytes([info, 1]), hashlib.sha256).digest()[:16]


def gcm_section(m, addr, key):
    total = struct.unpack("<I", m.read(addr, 4))[0]
    n = total - 0x1C
    iv = m.read(addr + 4, 12)
    ct = m.read(addr + 16, n)
    tag = m.read(addr + 16 + n, 16)
    return AESGCM(key).decrypt(iv, ct + tag, None)


def wb_emulate(binpath, tables, inputs):
    """Run the in-binary white-box AES (0xA6DA4) on constant inputs. Pure function of (binary, tables)."""
    from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_PROT_ALL
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_SP, UC_ARM64_REG_LR
    d = open(binpath, "rb").read()
    m = MachO(d)
    B = 0x100000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for name, vm, vs, fo, fs in m.segs:
        if name == "__PAGEZERO" or vs == 0:
            continue
        lo, hi = vm & ~0x3FFF, (vm + vs + 0x3FFF) & ~0x3FFF
        mu.mem_map(B + lo, hi - lo, UC_PROT_ALL)
        mu.mem_write(B + vm, d[fo:fo + min(fs, vs)])
    HEAP, STACK, END = 0x50000000, 0x70000000, 0x42000000
    mu.mem_map(HEAP, 0x400000); mu.mem_map(STACK, 0x100000); mu.mem_map(END, 0x1000)
    mu.mem_write(HEAP + 0x1000, tables)
    mu.mem_write(B + WB_TABLE_PTR, struct.pack("<Q", HEAP + 0x1000))
    res = {}
    for va, n in inputs.items():
        src, out = HEAP + 0x200000, HEAP + 0x300000
        mu.mem_write(src, m.read(va, n))
        mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000); mu.reg_write(UC_ARM64_REG_LR, END)
        for i, v in enumerate((0, src, out, n)):
            mu.reg_write(UC_ARM64_REG_X0 + i, v)
        mu.emu_start(B + WB_FUNC, END, count=50_000_000)
        res[va] = bytes(mu.mem_read(out, n))
    return res


def parse_imports(p):
    lines = []
    total = struct.unpack_from("<I", p, 0)[0]
    end = 4 + total
    dlopen_got, dlsym_got = struct.unpack_from("<QQ", p, 4)
    lines.append("dlopen GOT=%#x dlsym GOT=%#x" % (dlopen_got, dlsym_got))
    i = 20
    for _ in range(3):  # len-prefixed: lib, sym, sym
        l = p[i]; lines.append("bootstrap: %s" % p[i + 1:i + l].decode(errors="replace")); i += 1 + l
    while i < end:
        got = struct.unpack_from("<I", p, i)[0]
        j = i + 8
        k = p.index(b"\0", j); sym = p[j:k]; j = k + 1
        k = p.index(b"\0", j); lib = p[j:k]; j = k + 1
        flag = p[j]; j += 1
        extra = ""
        if flag:
            a, b = struct.unpack_from("<II", p, j); j += 8; extra = " extra=(%#x,%#x)" % (a, b)
        lines.append("GOT %#08x  %-60s %s flag=%d%s" % (got, sym.decode(errors="replace"), lib.decode(errors="replace"), flag, extra))
        i = j
    return "\n".join(lines)


def ctr(key, nonce8, tag, idx=0):
    return Cipher(algorithms.AES(key), modes.CTR(nonce8 + bytes([tag]) + idx.to_bytes(3, "big") + b"\0" * 4)).decryptor()


POOL_KEYTAB_VA = 0xBD2956   # 8 x u32 table used by decoy_string_decrypt (inside the pool)


def pool_string(pool, pool_base, va, maxlen=1024):
    """decoy_string_decrypt 0x1352A4: blob = seedX(u32) seedY(u32) ct[]; 64-step ARX keystream with 8-word table."""
    M = 0xFFFFFFFF
    T = struct.unpack_from("<8I", pool, POOL_KEYTAB_VA - pool_base)
    o = va - pool_base
    x, y = struct.unpack_from("<II", pool, o)
    data = pool[o + 8:o + 8 + maxlen]
    out = bytearray()
    for i, c in enumerate(data):
        if i % 8 == 0:
            cnt = 0
            while True:
                a, b = x, y
                v72 = (b + cnt + a + (((a << 6) ^ (a >> 8)) & M) + T[cnt & 6]) & M
                c1 = cnt | 1
                v74 = (a + c1 + v72 + (((v72 << 6) ^ (v72 >> 8)) & M) + T[c1 & 7]) & M
                done = cnt >= 62
                cnt += 2; y, x = v72, v74
                if done:
                    break
            ks = struct.pack("<II", v74, v72)
        ch = c ^ ks[i % 8]
        if ch == 0:
            break
        out.append(ch)
    return bytes(out)


def parse_tlv(p):
    out, i = [], 0
    while i + 5 <= len(p):
        t = p[i]; l = struct.unpack_from("<I", p, i + 1)[0]; v = p[i + 5:i + 5 + l]
        txt = v.decode() if v and all(32 <= c < 127 for c in v) else v.hex()
        out.append("tag %#04x len %4d : %s" % (t, l, txt))
        i += 5 + l
    return "\n".join(out)


def main():
    binpath, outdir = sys.argv[1], sys.argv[2]
    os.makedirs(outdir, exist_ok=True)
    m = MachO(open(binpath, "rb").read())
    vs = m.vsections()
    for k, v in vs.items():
        print("vsection %-12s %-8s addr=%#x size=%#x" % (k, v[0], v[1], v[2]))
    res = {}
    for sect, info in INFO.items():
        key = hkdf_key(m, info)
        p = gcm_section(m, vs[sect][1], key)
        res[sect] = p
        print("%s: HKDF info=%#x key=%s -> %d bytes (GCM tag OK)" % (sect, info, key.hex(), len(p)))
    open(os.path.join(outdir, "content10.bin"), "wb").write(res["__content10"])
    open(os.path.join(outdir, "content10.txt"), "w").write(parse_imports(res["__content10"]))
    open(os.path.join(outdir, "content9_l1.bin"), "wb").write(res["__content9"])

    try:
        wbk = wb_emulate(binpath, res["__content9"], WRAPPED)
    except ImportError:
        print("unicorn not available: skipping white-box dependent sections")
        return
    open(os.path.join(outdir, "wb_keys.txt"), "w").write(
        "\n".join("WB_AES_dec(%#x[%d]) = %s" % (a, WRAPPED[a], v.hex()) for a, v in wbk.items()) + "\n")
    k = wbk[0x1BCB48]
    a = vs["__content11"][1]
    n = struct.unpack(">I", m.read(a, 4))[0]
    p = Cipher(algorithms.AES(k[:16]), modes.CTR(k[16:32])).decryptor().update(m.read(a + 4, n))
    open(os.path.join(outdir, "content11.bin"), "wb").write(p)
    open(os.path.join(outdir, "content11.txt"), "w").write(parse_tlv(p))
    print("__content11: AES-128-CTR key=%s ctr=%s -> %d bytes" % (k[:16].hex(), k[16:].hex(), len(p)))

    base0, _ = m.section("__DATA0", "__content0")
    nonce8 = m.read(base0 + 4, 8)
    # __content1 -> real __content2 pool (tag 1, whole section, counter starts at idx 0)
    _, a1, n1 = vs["__content1"]
    pool = ctr(wbk[0x1BCB08], nonce8, 1).update(m.read(a1, n1))
    open(os.path.join(outdir, "content1.bin"), "wb").write(pool)
    print("__content1: AES-128-CTR key=%s ctr=%s|01|000000|00000000 -> real __content2 pool" % (wbk[0x1BCB08].hex(), nonce8.hex()))
    # hex string sections (tag = section number, idx = string index)
    for sect, tag in (("__content7", 7), ("__content8", 8)):
        _, a, n = vs[sect]
        lines = []
        for i, h in enumerate(m.read(a, n).split(b"\0")):
            if not h:
                continue
            try:
                pt = ctr(wbk[0x1BCAF8], nonce8, tag, i).update(bytes.fromhex(h.decode()))
            except ValueError:
                continue
            lines.append("%d\t%s\t%s" % (i, h.decode(), pt.rstrip(b"\0").decode(errors="replace")))
        open(os.path.join(outdir, sect.strip("_") + ".txt"), "w").write("\n".join(lines) + "\n")
        print("%s: %d hex strings decrypted" % (sect, len(lines)))
    sites = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data", "maps", "strsites.json")
    if os.path.exists(sites):
        import json
        pool_base = vs["__content2"][1]
        rows = []
        for cs, fs, fn, blob in json.load(open(sites)):
            if isinstance(blob, str) and blob.startswith("0x"):
                b = int(blob, 16)
                if pool_base <= b < pool_base + len(pool):
                    rows.append("%s\t%s\t%s\t%r" % (cs, fn, blob, pool_string(pool, pool_base, b).decode(errors="replace")))
                    continue
            rows.append("%s\t%s\t%s\t<unresolved blob pointer>" % (cs, fn, blob))
        open(os.path.join(outdir, "strings.tsv"), "w").write("callsite\tfunction\tblob\tplaintext\n" + "\n".join(rows) + "\n")
        print("strings.tsv: %d call sites" % len(rows))


if __name__ == "__main__":
    main()
