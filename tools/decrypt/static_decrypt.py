#!/usr/bin/env python3
"""Static decryptor for DexProtector iOS runtime (ios_runtime) virtual sections.

Usage: static_decrypt.py <ios_runtime binary> <outdir> [--build build.json] [--sites strsites.json]

Reads only the Mach-O file and the build file (addresses located by
tools/locate/locate.py; the committed file for build 20261106-202612031342 is
picked automatically by sha256). Produces:
  content10.bin   AES-128-GCM plaintext of __content10 (import table)
  content9_l1.bin AES-128-GCM plaintext of __content9 (white-box AES tables)
  content11.bin   AES-128-CTR plaintext of __content11 (runtime config TLV), key from the white-box
  content11.txt   parsed TLV
  content10.txt   parsed import records
  wb_keys.txt     white-box outputs for the wrapped keys (config, string pool, ObjC names)
  content1.bin    AES-128-CTR(key = WB(string_pool blob)) plaintext of __content1 = the real __content2 pool
  content7.txt / content8.txt  hex strings -> AES-128-CTR(key = WB(objc_names blob))
  strings.tsv     dp_string_decrypt call sites decrypted against the real pool. Sites come from the
                  build file; --sites takes an IDA export [[callsite, func_start, func_name, blob], ...].

Scheme:
  ikm  = bytes of (__TEXT,__text), found by the name hash h*31+c of the 16-byte names
  prk  = HMAC-SHA256(salt = 32 bytes at data["hkdf_salt"], ikm)            (HKDF-Extract)
  key  = HMAC-SHA256(prk, info || 0x01)[:16]                               (HKDF-Expand, L=16)
         info = values["info_content10"] / values["info_content9"]
  blob = u32 total_len | iv[12] | ct[total_len-28] | tag[16]               (AES-128-GCM, no AAD)
"""
import argparse, json, os, struct, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "locate"))
import dpbuild                                   # noqa: E402
from macho import MachO, name_hash               # noqa: E402,F401
import dpcrypto as C                             # noqa: E402
from dpcrypto import ctr, parse_imports, parse_tlv   # noqa: E402,F401  (re-exported for other tools)

java_hash16 = name_hash


def hkdf_key(m, salt_va, info):
    ta, ts = m.section("__TEXT", "__text")
    return C.hkdf(m.read(salt_va, 32), m.read(ta, ts), bytes([info]))


def gcm_section(m, addr, key):
    return C.gcm_open(key, m.read(addr, m.u32(addr) + 4))


def wb_emulate(m, bi, tables, inputs):
    """Run the in-binary white-box AES (WB-1) on constant inputs {va: length}."""
    from uemu import WhiteBox
    wb = WhiteBox(m, tables, bi.sym("wb_aes_cbc_decrypt"), bi.data("wb_table_ptr"), imports=bi.imports)
    return {va: wb.dec_va(va, n) for va, n in inputs.items()}


def pool_string(pool, pool_base, va, keytab_va, maxlen=1024):
    return C.pool_string(pool, pool_base, keytab_va, va, maxlen)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("outdir")
    ap.add_argument("--build", help="build file (default: matched by sha256)")
    ap.add_argument("--sites", help="IDA-exported string call sites instead of the build file's list")
    a = ap.parse_args()
    binpath, outdir = a.binary, a.outdir
    bi = dpbuild.load(a.build) if a.build else dpbuild.for_binary(binpath)
    os.makedirs(outdir, exist_ok=True)
    m = MachO(open(binpath, "rb").read())
    _, nonce8, vs = m.vtable()
    for k, v in vs.items():
        print("vsection %-12s %-8s addr=%#x size=%#x" % (k, v[0], v[1], v[2]))
    salt = bi.data("hkdf_salt")
    res = {}
    for sect, info in (("__content10", bi.val("info_content10")), ("__content9", bi.val("info_content9"))):
        key = hkdf_key(m, salt, info)
        p = gcm_section(m, vs[sect][1], key)
        res[sect] = p
        print("%s: HKDF info=%#x key=%s -> %d bytes (GCM tag OK)" % (sect, info, key.hex(), len(p)))
    open(os.path.join(outdir, "content10.bin"), "wb").write(res["__content10"])
    open(os.path.join(outdir, "content10.txt"), "w").write(parse_imports(res["__content10"]))
    open(os.path.join(outdir, "content9_l1.bin"), "wb").write(res["__content9"])

    blobs = bi.blobs()
    wrapped = dict(blobs[r] for r in ("config", "string_pool", "objc_names"))
    try:
        wbk = wb_emulate(m, bi, res["__content9"], wrapped)
    except ImportError:
        print("unicorn not available: skipping white-box dependent sections")
        return
    open(os.path.join(outdir, "wb_keys.txt"), "w").write(
        "\n".join("WB_AES_dec(%#x[%d]) = %s" % (va, wrapped[va], v.hex()) for va, v in wbk.items()) + "\n")
    k = wbk[blobs["config"][0]]
    p = C.config_decrypt(m.read, vs["__content11"][1], k)
    open(os.path.join(outdir, "content11.bin"), "wb").write(p)
    open(os.path.join(outdir, "content11.txt"), "w").write(parse_tlv(p))
    print("__content11: AES-128-CTR key=%s ctr=%s -> %d bytes" % (k[:16].hex(), k[16:].hex(), len(p)))

    kpool, kname = wbk[blobs["string_pool"][0]], wbk[blobs["objc_names"][0]]
    _, a1, n1 = vs["__content1"]
    pool = ctr(kpool, nonce8, 1).update(m.read(a1, n1))
    open(os.path.join(outdir, "content1.bin"), "wb").write(pool)
    print("__content1: AES-128-CTR key=%s ctr=%s|01|000000|00000000 -> real __content2 pool" % (kpool.hex(), nonce8.hex()))
    for sect, tag in (("__content7", 7), ("__content8", 8)):
        _, va, n = vs[sect]
        lines = []
        for i, h in enumerate(m.read(va, n).split(b"\0")):
            if not h:
                continue
            try:
                pt = ctr(kname, nonce8, tag, i).update(bytes.fromhex(h.decode()))
            except ValueError:
                continue
            lines.append("%d\t%s\t%s" % (i, h.decode(), pt.rstrip(b"\0").decode(errors="replace")))
        open(os.path.join(outdir, sect.strip("_") + ".txt"), "w").write("\n".join(lines) + "\n")
        print("%s: %d hex strings decrypted" % (sect, len(lines)))

    if a.sites:
        sites = [(cs, fn, blob) for cs, fs, fn, blob in json.load(open(a.sites))]
    else:
        sites = [tuple(x) for x in bi.string_sites]
    pool_base = vs["__content2"][1]
    keytab = bi.data("string_keytab")
    rows = []
    for cs, fn, blob in sites:
        if isinstance(blob, str) and blob.startswith("0x"):
            b = int(blob, 16)
            if pool_base <= b < pool_base + len(pool):
                rows.append("%s\t%s\t%s\t%r" % (cs, fn, blob, pool_string(pool, pool_base, b, keytab).decode(errors="replace")))
                continue
        rows.append("%s\t%s\t%s\t<unresolved blob pointer>" % (cs, fn, blob))
    open(os.path.join(outdir, "strings.tsv"), "w").write("callsite\tfunction\tblob\tplaintext\n" + "\n".join(rows) + "\n")
    print("strings.tsv: %d call sites" % len(rows))


if __name__ == "__main__":
    main()
