#!/usr/bin/env python3
"""Recompute the DexProtector TLV tag 0x23 blob (INT-05 code-integrity table) offline.

Usage: verify_blob23.py <ios_runtime> <App.app> [content11.bin]

content11.bin = decrypted runtime config TLV (static_decrypt.py output). If omitted, the
script uses data/decrypted/content11.bin when the binary is the analysed build, else runs
static_decrypt.py to a temp dir. Salt address and info byte come from the build file
(tools/locate/locate.py).

Algorithm (rasp_check_bundle_image_text_hash):
  ikm  = in-memory __TEXT,__text of the dyld image whose path contains
         "Frameworks/ios_runtime.framework/ios_runtime"   (bytes at sect.addr + slide, size sect.size)
  key  = HKDF-SHA256(salt = 32 B at data["hkdf_salt"], ikm, info = values["info_bundle_hmac"] ("X"), L = 16)
  for every dyld image whose standardized path hasPrefix(standardized bundlePath)
      and is not excluded (tag 0x27 list, empty here) and passes sub_139D2C (no __content12 marker):
      for every section (__TEXT, __text):
          tag = HMAC-SHA256(key, section bytes)   (32 B)
          tag must equal one of the 32-byte entries of blob 0x23 (len/32 entries, any order)
          else: g_rasp_threat_flags |= 0x80, event 1, code 750, seal + wipe container
"""
import hashlib, hmac, os, struct, subprocess, sys, tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import dpbuild

SELF_PATH = "Frameworks/ios_runtime.framework/ios_runtime"


def thin(d):
    """Return the arm64 slice of a (possibly fat) Mach-O, or None."""
    if d[:4] == b"\xcf\xfa\xed\xfe":
        return d
    if d[:4] in (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
        is64 = d[3] == 0xBF
        n = struct.unpack_from(">I", d, 4)[0]
        for i in range(n):
            if is64:
                cpu, sub, off, size = struct.unpack_from(">iiQQ", d, 8 + 32 * i)
            else:
                cpu, sub, off, size = struct.unpack_from(">iiII", d, 8 + 20 * i)
            if cpu == 0x0100000C:
                return d[off:off + size]
    return None


def macho(d):
    ncmds = struct.unpack_from("<I", d, 16)[0]
    off, segs, secs, cryptid = 32, [], [], None
    for _ in range(ncmds):
        cmd, cs = struct.unpack_from("<II", d, off)
        if cmd == 0x19:  # LC_SEGMENT_64
            sn = d[off + 8:off + 24].rstrip(b"\0")
            va, vs, fo, fs = struct.unpack_from("<QQQQ", d, off + 24)
            segs.append((sn, va, fo, fs))
            ns = struct.unpack_from("<I", d, off + 64)[0]
            for j in range(ns):
                s = off + 72 + 80 * j
                a, z, o = struct.unpack_from("<QQI", d, s + 32)
                secs.append((d[s + 16:s + 32].rstrip(b"\0"), d[s:s + 16].rstrip(b"\0"), a, z, o))
        elif cmd == 0x2C:  # LC_ENCRYPTION_INFO_64
            cryptid = struct.unpack_from("<I", d, off + 16)[0]
        off += cs
    return segs, secs, cryptid


def va2off(segs, va):
    for sn, v, fo, fs in segs:
        if v <= va < v + fs:
            return va - v + fo
    raise ValueError(hex(va))


def text_sections(d):
    _, secs, cryptid = macho(d)
    return [d[o:o + z] for sg, sc, a, z, o in secs if sg == b"__TEXT" and sc == b"__text"], cryptid


def hkdf_sha256(salt, ikm, info, L):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm, t, i = b"", b"", 1
    while len(okm) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:L]


def load_blob(rt_path, cfg_path, bi):
    if cfg_path is None:
        here = os.path.dirname(os.path.abspath(__file__))
        cand = os.path.join(here, "..", "..", "data", "decrypted", "content11.bin")
        if os.path.exists(cand) and os.path.abspath(bi.path) == os.path.abspath(dpbuild.DEFAULT):
            cfg_path = cand
        else:
            tmp = tempfile.mkdtemp()
            subprocess.check_call([sys.executable, os.path.join(here, "static_decrypt.py"), rt_path, tmp])
            cfg_path = os.path.join(tmp, "content11.bin")
    p = open(cfg_path, "rb").read()
    i, tags = 0, {}
    while i + 5 <= len(p):
        t, n = p[i], struct.unpack_from("<I", p, i + 1)[0]
        tags[t] = p[i + 5:i + 5 + n]
        i += 5 + n
    return tags.get(0x23, b""), tags.get(0x27, b"")


def main():
    rt_path, app = sys.argv[1], sys.argv[2]
    bi = dpbuild.for_binary(rt_path)
    salt_va, info = bi.data("hkdf_salt"), bytes([bi.val("info_bundle_hmac")])
    blob, excl = load_blob(rt_path, sys.argv[3] if len(sys.argv) > 3 else None, bi)
    table = [blob[i:i + 32] for i in range(0, len(blob) & ~31, 32)]
    print("blob 0x23: %d bytes = %d HMAC-SHA256 tags; exclusion list (tag 0x27): %r" % (len(blob), len(table), excl))

    rt = thin(open(rt_path, "rb").read())
    segs, _, _ = macho(rt)
    salt = rt[va2off(segs, salt_va):][:32]
    (ikm,), _ = text_sections(rt)
    key = hkdf_sha256(salt, ikm, info, 16)
    print("salt @%#x = %s" % (salt_va, salt.hex()))
    print("ikm  = ios_runtime __TEXT,__text, %d bytes, sha256 %s" % (len(ikm), hashlib.sha256(ikm).hexdigest()[:16]))
    print("key  = HKDF-SHA256(salt, ikm, info=%r, 16) = %s\n" % (info.decode("latin1"), key.hex()))

    found = set()
    for root, _, files in os.walk(app):
        for f in sorted(files):
            p = os.path.join(root, f)
            try:
                with open(p, "rb") as fh:
                    if fh.read(4) not in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"):
                        continue
                d = thin(open(p, "rb").read())
            except OSError:
                continue
            if d is None:
                continue
            texts, cryptid = text_sections(d)
            for t in texts:
                tag = hmac.new(key, t, hashlib.sha256).digest()
                idx = table.index(tag) if tag in table else None
                if idx is not None:
                    # the table may hold the same tag several times (e.g. images with an empty __text)
                    found.update(i for i, e in enumerate(table) if e == tag)
                note = " (FairPlay-encrypted on disk: in-memory text differs, cannot verify offline)" if cryptid else ""
                print("%-4s %s  %s%s" % ("#%d" % idx if idx is not None else "--", tag.hex(), os.path.relpath(p, app), note))
    missing = [i for i in range(len(table)) if i not in found]
    dups = len(table) - len(set(table))
    print("\n%d/%d blob entries reproduced%s%s" % (len(found), len(table),
          " (%d duplicate entries)" % dups if dups else "",
          "" if not missing else "; unmatched: %s" % missing))
    sys.exit(0 if not missing else 1)


if __name__ == "__main__":
    main()
