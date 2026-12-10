#!/usr/bin/env python3
"""Map each runtime-config TLV tag to the cfg bytes it sets, by emulating the parser.

Runs dp_parse_config_tlv on the ORIGINAL bytes of the binary (tools/emu/lite_emu.py with
patched=False; emulating the deobfuscated IDB bytes gave wrong layouts) and diffs the
200-byte cfg struct between runs:

  1-byte tags        value flipped (v ^ 1)       -> the byte(s) that change
  longer tags        record moved to the end of the TLV, then removed
                                                -> the fields it fills (pointer, length);
                                                   moving it first keeps the heap addresses
                                                   of the other records unchanged
  absent tags        record added (sample value) -> the fields it fills (0x18 / 0x19 use
                                                    tools/netcfg/make_cfg.py)

The parser address and the cfg address come from the build file (dpbuild). The TLV is the
decrypted __content11 (default data/decrypted/content11.bin; --tlv for another build, for
example <pipeline out>/decrypted/content11.bin).

    python3 tools/emu/config_map.py [--bin ios_runtime] [--tlv content11.bin] [--check docs/07-config.md]

--check compares the cfg column of the tag table in docs/07-config.md with the result and
exits non-zero on a mismatch.
"""
import argparse, os, re, struct, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE)); sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "netcfg"))
import dpenv
from lite_emu import Emu
import make_cfg

CFG_SIZE = 200
TLV_ADDR = 0x60100000
HEAP_LO, HEAP_HI = 0x60000000, 0x61000000


def parse(blob):
    return make_cfg.parse(blob)


def build(recs):
    return b"".join(make_cfg.rec(t, v) for t, v in recs)


class Runner:
    def __init__(self, binpath):
        self.binpath = binpath
        e = Emu(patched=False, binpath=binpath)
        self.parser = e.bi.sym("dp_parse_config_tlv")
        self.cfg = e.bi.data("g_runtime_config")

    def run(self, blob):
        e = Emu(patched=False, binpath=self.binpath)
        e.uc.mem_write(TLV_ADDR, blob)
        e.uc.mem_write(self.cfg, b"\0" * CFG_SIZE)
        ret = e.call(self.parser, [TLV_ADDR, len(blob), self.cfg], maxi=20000000)
        return ret & 0xffffffff, bytes(e.uc.mem_read(self.cfg, CFG_SIZE)), e


def diff(a, b):
    return [i for i in range(CFG_SIZE) if a[i] != b[i]]


def ranges(offs):
    out = []
    for o in offs:
        if out and o == out[-1][1] + 1:
            out[-1][1] = o
        else:
            out.append([o, o])
    return out


def qwords(cfg, offs):
    """8-aligned qwords touched by offs that look like heap pointers."""
    ptrs = []
    for o in sorted({o & ~7 for o in offs}):
        v = struct.unpack_from("<Q", cfg, o)[0]
        if HEAP_LO <= v < HEAP_HI:
            ptrs.append(o)
    return ptrs


SAMPLES = {
    0x18: lambda: parse(make_cfg.tag18(mode=2, min_sct=1, hosts=[(1, "example.com")]))[0][1],
    0x19: lambda: parse(make_cfg.tag19(mode=2, entries=[{"host": "example.com", "pins": ["AAAA"]}]))[0][1],
}


def map_tags(r, blob):
    recs = parse(blob)
    ret, base, _ = r.run(blob)
    if ret != 0:
        raise SystemExit("parser returned %#x on the unmodified TLV" % ret)
    rows = []
    for i, (t, v) in enumerate(recs):
        if len(v) == 1:
            ref = base
            ret2, c, _ = r.run(build(recs[:i] + [(t, bytes([v[0] ^ 1]))] + recs[i + 1:]))
            how = "flip"; src = c
        else:
            moved = recs[:i] + recs[i + 1:] + [(t, v)]
            _, ref, _ = r.run(build(moved))
            ret2, c, _ = r.run(build(recs[:i] + recs[i + 1:]))
            how = "remove"; src = ref
        d = diff(ref, c)
        rows.append(dict(tag=t, len=len(v), value=v, how=how, ret=ret2, offs=d, ptrs=qwords(src, d)))
    present = {t for t, _ in recs}
    for t in sorted(SAMPLES):
        if t in present:
            continue
        v = SAMPLES[t]()
        ret2, c, _ = r.run(blob + make_cfg.rec(t, v))
        d = diff(base, c)
        rows.append(dict(tag=t, len=None, value=v, how="add", ret=ret2, offs=d, ptrs=qwords(c, d)))
    return base, rows


def fmt_value(row):
    v = row["value"]
    if row["how"] == "add":
        return "absent"
    if len(v) == 1:
        return str(v[0])
    if len(v) == 0:
        return "empty"
    if all(32 <= c < 127 for c in v):
        return repr(v.decode())
    return "%d bytes" % len(v)


def fields(row):
    """Changed byte runs; a heap pointer counts as one 8-byte field."""
    offs = set(row["offs"])
    for p in row["ptrs"]:
        offs |= set(range(p, p + 8))
    return ranges(sorted(offs))


def fmt_cfg(row, base_addr):
    rs = fields(row)
    if not rs:
        return "-"
    parts = []
    for a, b in rs:
        parts.append("%X" % (base_addr + a) if a == b else "%X-%X" % (base_addr + a, base_addr + b))
    s = ", ".join(parts)
    if row["ptrs"]:
        s += " (ptr at %s)" % ", ".join("%X" % (base_addr + p) for p in row["ptrs"])
    return s


# ------------------------------------------------------------------ doc check
def doc_rows(path):
    """(tags, first cfg address) from the tag table of docs/07-config.md."""
    out = []
    for line in open(path, encoding="utf-8"):
        m = re.match(r"\|\s*`0x([0-9a-f]+)(?:[\u2013-](?:0x)?([0-9a-f]+))?`\s*\|\s*`([0-9A-F]+)", line)
        if not m:
            continue
        t0 = int(m.group(1), 16); t1 = int(m.group(2), 16) if m.group(2) else t0
        out.append((list(range(t0, t1 + 1)), int(m.group(3), 16)))
    return out


def check(path, rows, base_addr):
    by_tag = {r["tag"]: r for r in rows}
    bad = 0; n = 0
    for tags, addr in doc_rows(path):
        for k, t in enumerate(tags):
            r = by_tag.get(t)
            want = addr + k
            got = base_addr + fields(r)[0][0] if r and r["offs"] else None
            n += 1
            if got != want:
                bad += 1
                print("MISMATCH tag %#04x: doc %X, emulated %s" % (t, want, "%X" % got if got else "-"))
    print("doc check: %d tags, %d mismatches" % (n, bad))
    return bad


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", default=dpenv.BIN)
    ap.add_argument("--tlv", default=dpenv.data("decrypted", "content11.bin"))
    ap.add_argument("--check", help="docs/07-config.md to compare with")
    ap.add_argument("--out", default=dpenv.work("config_map.md"))
    a = ap.parse_args()
    r = Runner(a.bin)
    blob = open(a.tlv, "rb").read()
    base, rows = map_tags(r, blob)
    lines = ["# Config tag map", "", "Parser 0x%X, cfg 0x%X, %d records, emulated on the original bytes." % (r.parser, r.cfg, len(parse(blob))), "",
             "| Tag | Len | Value | Probe | Parser ret | cfg bytes changed |", "|---|---|---|---|---|---|"]
    for row in sorted(rows, key=lambda x: x["tag"]):
        lines.append("| `0x%02x` | %s | %s | %s | %d | %s |" % (row["tag"], "-" if row["len"] is None else row["len"], fmt_value(row),
                                                         row["how"], row["ret"], fmt_cfg(row, r.cfg)))
    txt = "\n".join(lines) + "\n"
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    open(a.out, "w").write(txt)
    print(txt)
    if a.check:
        sys.exit(1 if check(a.check, rows, r.cfg) else 0)


if __name__ == "__main__":
    main()
