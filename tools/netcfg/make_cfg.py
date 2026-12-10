#!/usr/bin/env python3
"""Build a DexProtector ios_runtime __content11 plaintext TLV with the network module enabled.

Container (plaintext of __content11 after AES-CTR): sequence of records
    u8 tag | u32 LE length | value[length]
parsed by dp_parse_config_tlv into the 200-byte cfg g_runtime_config. Absolute addresses in this
text are those of build 20261106-202612031342 (parser 0x93230, cfg 0xBBF928); for another build take
symbols["dp_parse_config_tlv"] and data["g_runtime_config"] from its build file, the field offsets
relative to the cfg base are the same. The parser returns 0 only if
every record is consumed exactly (a short/long value -> -1 -> dp_load_runtime_config does not latch and
the cfg stays zeroed after the next memset).

Tag 0x18 -- network policy A ("TLS/CT probe" host list), cfg 0xBBF950..0xBBF978
    +0  u8   mode           BBF950  1 = report only (probe failure reported, connection allowed)
                                     2 = enforce (probe result 0 -> connection denied); other = silent
    +1  u8   probe_all      BBF951  1 = probe every host (ignore the list)
    +2  u32  reserved_a     BBF954  (copied; no consumer in the policy/probe path)
    +6  s32  reserved_b     BBF958  (copied; read by the write() hook 0x5A718 only)
    +10 u64  min_sct        BBF960  number of valid SCTs the leaf certificate must carry (CT policy);
                                     truncated to int, passed to the probe worker ctx+40
    +18 u16  n_hosts        BBF968
    +20 n_hosts x { u8 flags (bit0 = also match as *.suffix: char before match must be '.'),
                    char host[] NUL-terminated }          -> BBF970: 16-byte {u8 flags; char *host}
    BBF978 := 1 when the tag is seen

Tag 0x19 -- network policy B ("pinning" host list), cfg 0xBBF980..0xBBF998
    +0  u8   mode           BBF980  same semantics as policy A mode (1 report-only, 2 enforce)
    +1  u8   probe_all      BBF981  1 = probe unlisted hosts / entries with empty sets (then system trust:
                                     SecTrustEvaluateWithError decides)
    +2  u32  reserved_a     BBF984
    +6  s32  reserved_b     BBF988
    +10 u16  n_hosts        BBF98C
    +12 n_hosts x { u8 flags (bit0 = subdomain match),
                    char host[]\\0,
                    u16 n_pins,   n_pins  x char pin[]\\0      (primary pins, honoured only while time() < expiry)
                    u16 n_anchors, n_anchors x char res[]\\0  (main-bundle resource names of trust-anchor certs,
                                                              pathForResource:ofType:nil + mbedtls_x509_crt_verify)
                    char expiry[]\\0 }                          (decimal unix time, strtol base 10)
             -> BBF990: 56-byte {u8 flags; char *host; u16 n_pins; char **pins; u16 n_anch; char **anchors; char *expiry}
    BBF998 := 1 when the tag is seen

Pins are base64(SHA-256(SubjectPublicKeyInfo DER)) of any certificate in the served chain (leaf or CA).
mode (both policies): 1 = report only, 2 = enforce; the report "reaction" field is 1 for mode 1, 2 otherwise.
"""
import struct, sys, os, json, argparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import dpenv
BASE_TLV = dpenv.data("decrypted", "content11.bin")


def rec(tag, val):
    return bytes([tag]) + struct.pack("<I", len(val)) + val


def cstr(s):
    b = s.encode() if isinstance(s, str) else s
    assert b"\0" not in b
    return b + b"\0"


def tag18(mode=2, probe_all=0, min_sct=0, hosts=(), ra=0, rb=0):
    v = struct.pack("<BBIiQ", mode, probe_all, ra, rb, min_sct) + struct.pack("<H", len(hosts))
    for h in hosts:
        flags, host = (h if isinstance(h, (tuple, list)) else (1, h))
        v += bytes([flags]) + cstr(host)
    return rec(0x18, v)


def tag19(mode=2, probe_all=0, entries=(), ra=0, rb=0):
    v = struct.pack("<BBIi", mode, probe_all, ra, rb) + struct.pack("<H", len(entries))
    for e in entries:
        v += bytes([e.get("flags", 1)]) + cstr(e["host"])
        pins = e.get("pins", []); bk = e.get("anchors", e.get("backup", []))
        v += struct.pack("<H", len(pins)) + b"".join(cstr(p) for p in pins)
        v += struct.pack("<H", len(bk)) + b"".join(cstr(p) for p in bk)
        v += cstr(str(e.get("expiry", 4102444800)))      # 2100-01-01
    return rec(0x19, v)


def parse(blob):
    out = []; i = 0
    while i < len(blob):
        t = blob[i]; n = struct.unpack_from("<I", blob, i + 1)[0]
        out.append((t, blob[i + 5:i + 5 + n])); i += 5 + n
    assert i == len(blob), "trailing bytes"
    return out


def build(base=None, a=None, b=None, overrides=None):
    """base TLV (real content11) minus any old 0x18/0x19, plus the requested policy records."""
    base = open(BASE_TLV, "rb").read() if base is None else base
    recs = [(t, v) for t, v in parse(base) if t not in (0x18, 0x19) and t not in (overrides or {})]
    for t, v in (overrides or {}).items():
        recs.append((t, v))
    blob = b"".join(rec(t, v) for t, v in recs)
    if a is not None: blob += tag18(**a)
    if b is not None: blob += tag19(**b)
    return blob


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=dpenv.work("content11_net.bin"))
    ap.add_argument("--base", help="decrypted __content11 of the target build (default: data/decrypted/content11.bin)")
    ap.add_argument("--json", help="JSON file {a:{...}, b:{...}} with policy parameters")
    a_ = ap.parse_args()
    if a_.json:
        p = json.load(open(a_.json))
    else:
        p = {"a": {"mode": 2, "min_sct": 0, "hosts": [[1, "revolut.com"]]},
             "b": {"mode": 2, "entries": [{"flags": 1, "host": "revolut.com",
                                           "pins": ["AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="], "backup": [], "expiry": 4102444800}]}}
    blob = build(base=open(a_.base, "rb").read() if a_.base else None, a=p.get("a"), b=p.get("b"))
    open(a_.out, "wb").write(blob)
    for t, v in parse(blob):
        if t in (0x18, 0x19): print("tag %#x len %d : %s" % (t, len(v), v.hex()))
    print("wrote", a_.out, len(blob), "bytes")
