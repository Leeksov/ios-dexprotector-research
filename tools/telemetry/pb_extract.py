#!/usr/bin/env python3
"""Find the nanopb 0.4 message descriptors (pb_msgdesc_t) in the binary, without IDA.

pb_msgdesc_t on arm64 (40 bytes):
  +0  const uint32_t *field_info        -> __TEXT,__const
  +8  const pb_msgdesc_t **submsg_info  -> array of descriptor pointers
  +16 const uint8_t *default_value
  +24 bool (*field_callback)(...)       -> __text or 0
  +32 u16 field_count, +34 u16 required_field_count, +36 u16 largest_tag

Every pointer-aligned slot of the __DATA,__const section is tried; a candidate is kept
when the pointers fall in the right sections and its field_info words decode into exactly
field_count fields with valid nanopb types whose largest tag equals largest_tag.

    python3 tools/telemetry/pb_extract.py [--bin ios_runtime] [-o descs.json]

Output (default $DP_WORK/telemetry/descs.json), one object per descriptor:
  {"desc", "fi", "sm", "cb", "cnt", "req", "largest", "words": [field_info words],
   "subs": [descriptor address per submessage field]}
"""
import argparse, json, os, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(HERE)
sys.path.insert(0, TOOLS); sys.path.insert(0, os.path.join(TOOLS, "locate"))
import dpenv, dpbuild
from macho import MachO, thin

WORDS = {0: 1, 1: 2, 2: 4, 3: 8}


def decode_fields(words, cnt):
    """nanopb 0.4 field_info decoding (pb_common.c load_descriptor_values)."""
    i = 0; res = []
    for _ in range(cnt):
        if i >= len(words):
            return None
        w0 = words[i]; k = w0 & 3; n = WORDS[k]
        if i + n > len(words):
            return None
        w = words[i:i + n]; t = (w0 >> 8) & 0xFF
        if k == 0:
            tag = (w0 >> 2) & 0x3F; so = (w0 >> 24) & 0xF; do = (w0 >> 16) & 0xFF; ds = (w0 >> 28) & 0xF; asz = 1
        elif k == 1:
            asz = (w0 >> 16) & 0xFFF; tag = ((w0 >> 2) & 0x3F) | ((w[1] >> 28) << 6)
            so = (w0 >> 28) & 0xF; do = w[1] & 0xFFFF; ds = (w[1] >> 16) & 0xFFF
        elif k == 2:
            asz = w0 >> 16; tag = ((w0 >> 2) & 0x3F) | ((w[1] >> 8) << 6); so = w[1] & 0xFF; do = w[2]; ds = w[3]
        else:
            asz = w[4]; tag = ((w0 >> 2) & 0x3F) | ((w[1] >> 8) << 6); so = w[1] & 0xFF; do = w[2]; ds = w[3]
        res.append(dict(tag=tag, type=t, off=do, size=ds, arr=asz, so=so, nwords=n))
        i += n
    return res, i


class Scanner:
    def __init__(self, binpath):
        self.bi = dpbuild.for_binary(binpath)
        self.m = MachO(thin(open(binpath, "rb").read()))
        secs = self.m.sections()
        self.secs = secs
        self.ta, self.ts = self.bi.text

    def sect(self, va):
        s = self.m.section_of(va)
        return s

    def in_sect(self, va, seg, name):
        try:
            a, n = self.m.section(seg, name)
        except Exception:
            return False
        return a <= va < a + n

    def candidates(self):
        a, n = self.m.section("__DATA", "__const")
        out = []
        for p in range(a, a + n - 39, 8):
            fi, sm, dv, cb = struct.unpack("<4Q", bytes(self.m.read(p, 32)))
            cnt, req, largest = struct.unpack("<3H", bytes(self.m.read(p + 32, 6)))
            if not (1 <= cnt <= 128 and req <= cnt and cnt <= largest <= 0x1FFFFFFF):
                continue
            if not self.in_sect(fi, "__TEXT", "__const") or fi & 3:
                continue
            if cb and not (self.ta <= cb < self.ta + self.ts):
                continue
            words = list(struct.unpack("<%dI" % (cnt * 8), bytes(self.m.read(fi, cnt * 32))))
            r = decode_fields(words, cnt)
            if not r:
                continue
            fields, used = r
            if max(f["tag"] for f in fields) != largest or any((f["type"] & 0x0F) > 11 for f in fields):
                continue
            if len({f["tag"] for f in fields}) != cnt:
                continue
            nsub = sum(1 for f in fields if (f["type"] & 0x0F) in (8, 9))
            subs = [self.m.u64(sm + 8 * k) for k in range(nsub)]
            out.append(dict(desc=p, fi=fi, sm=sm, cb=cb, cnt=cnt, req=req, largest=largest,
                            words=words[:used], subs=subs))
        found = {d["desc"] for d in out}
        # a submessage pointer must name another descriptor
        return [d for d in out if all(s in found for s in d["subs"])]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", default=dpenv.BIN)
    ap.add_argument("-o", "--out", default=dpenv.work("telemetry", "descs.json"))
    a = ap.parse_args()
    ds = Scanner(a.bin).candidates()
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(ds, open(a.out, "w"), indent=0)
    print("%d descriptors -> %s" % (len(ds), a.out))


if __name__ == "__main__":
    main()
