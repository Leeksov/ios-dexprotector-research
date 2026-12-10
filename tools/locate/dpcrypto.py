"""Crypto primitives of the protector, reproduced offline (no addresses here)."""
import hashlib, hmac, struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag


def hkdf_prk(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk, info, L=16):
    okm, t, i = b"", b"", 1
    while len(okm) < L:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:L]


def hkdf(salt, ikm, info, L=16):
    return hkdf_expand(hkdf_prk(salt, ikm), info, L)


def gcm_parts(blob):
    """Level-1 blob: u32 total | iv[12] | ct[total-0x1C] | tag[16]."""
    total = struct.unpack_from("<I", blob, 0)[0]
    n = total - 0x1C
    return blob[4:16], blob[16:16 + n], blob[16 + n:32 + n]


def gcm_open(key, blob):
    iv, ct, tag = gcm_parts(blob)
    return AESGCM(key).decrypt(iv, ct + tag, None)


def gcm_try(key, blob):
    try:
        return gcm_open(key, blob)
    except (InvalidTag, ValueError):
        return None


def ctr_block(key, counter16):
    return Cipher(algorithms.AES(key), modes.CTR(counter16)).decryptor()


def ctr(key, nonce8, tag, idx=0):
    """Level-2 counter: nonce8 | tag | index (3 bytes BE) | 00000000."""
    return ctr_block(key, nonce8 + bytes([tag]) + idx.to_bytes(3, "big") + b"\0" * 4)


def hex_strings(raw):
    """NUL-separated hex strings of __content7/8, stopping at the first empty one: [(index, offset, hex)]."""
    out, off, idx = [], 0, 0
    while off < len(raw):
        e = raw.find(b"\0", off)
        e = len(raw) if e < 0 else e
        h = raw[off:e]
        if not h:
            break
        out.append((idx, off, h))
        off, idx = e + 1, idx + 1
    return out


def objc_name(key, nonce8, tag, idx, hexstr):
    """Decrypted name (with trailing NUL) or None when the hex string is malformed."""
    try:
        ct = bytes.fromhex(hexstr.decode())
    except ValueError:
        return None
    return ctr(key, nonce8, tag, idx).update(ct)


def pool_string(pool, pool_base, keytab_va, va, maxlen=1024):
    """dp_string_decrypt: blob = x(u32) y(u32) ct[]; 64-step ARX keystream keyed by an 8-word table in the pool."""
    M = 0xFFFFFFFF
    T = struct.unpack_from("<8I", pool, keytab_va - pool_base)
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
                cnt += 2
                y, x = v72, v74
                if done:
                    break
            ks = struct.pack("<II", v74, v72)
        ch = c ^ ks[i % 8]
        if ch == 0:
            break
        out.append(ch)
    return bytes(out)


def import_records(p):
    """Decrypted __content10: (dlopen GOT, dlsym GOT, bootstrap names, [(slot, symbol, library, flag, extra)])."""
    total = struct.unpack_from("<I", p, 0)[0]
    end = 4 + total
    dlopen_got, dlsym_got = struct.unpack_from("<QQ", p, 4)
    boot, i = [], 20
    for _ in range(3):                      # length-prefixed: lib, sym, sym
        n = p[i]
        boot.append(p[i + 1:i + n].decode(errors="replace"))
        i += 1 + n
    recs = []
    while i < end:
        got = struct.unpack_from("<I", p, i)[0]
        j = i + 8
        k = p.index(b"\0", j); sym = p[j:k].decode(errors="replace"); j = k + 1
        k = p.index(b"\0", j); lib = p[j:k].decode(errors="replace"); j = k + 1
        flag = p[j]; j += 1
        extra = None
        if flag:
            extra = struct.unpack_from("<II", p, j); j += 8
        recs.append((got, sym, lib, flag, extra))
        i = j
    return dlopen_got, dlsym_got, boot, recs


def parse_imports(p):
    dlopen_got, dlsym_got, boot, recs = import_records(p)
    lines = ["dlopen GOT=%#x dlsym GOT=%#x" % (dlopen_got, dlsym_got)]
    lines += ["bootstrap: %s" % b for b in boot]
    for got, sym, lib, flag, extra in recs:
        ex = " extra=(%#x,%#x)" % extra if extra else ""
        lines.append("GOT %#08x  %-60s %s flag=%d%s" % (got, sym, lib, flag, ex))
    return "\n".join(lines)


def tlv_records(p):
    """[(tag, value)] or None when the records do not consume the buffer exactly."""
    out, i = [], 0
    while i + 5 <= len(p):
        t = p[i]
        n = struct.unpack_from("<I", p, i + 1)[0]
        if i + 5 + n > len(p):
            return None
        out.append((t, p[i + 5:i + 5 + n]))
        i += 5 + n
    return out if i == len(p) else None


def parse_tlv(p):
    out, i = [], 0
    while i + 5 <= len(p):
        t = p[i]; l = struct.unpack_from("<I", p, i + 1)[0]; v = p[i + 5:i + 5 + l]
        txt = v.decode() if v and all(32 <= c < 127 for c in v) else v.hex()
        out.append("tag %#04x len %4d : %s" % (t, l, txt))
        i += 5 + l
    return "\n".join(out)


def config_decrypt(m_read, c11_addr, keyctr):
    """__content11 = u32 BE length | AES-128-CTR ciphertext; keyctr = 32 bytes (key | counter)."""
    n = struct.unpack(">I", m_read(c11_addr, 4))[0]
    return ctr_block(keyctr[:16], keyctr[16:32]).update(m_read(c11_addr + 4, n))
