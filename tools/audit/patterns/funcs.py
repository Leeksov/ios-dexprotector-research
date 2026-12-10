#!/usr/bin/env python3
"""Function list for the pattern scan, without IDA.

Sources, in order of preference:
  --ida DIR   the export of tools/audit/coverage/ida_functions.py (IDB functions with chunks)
  default     LC_FUNCTION_STARTS of the binary (each function ends at the next start or at
              the end of __text); if the load command is missing, the function starts found
              by the locator's AArch64 scanner (tools/locate/a64.py)

Names come from the reference name file data/build/<id>.names.json when the binary is the
analysed build, otherwise from the build file's located symbols; other functions keep the
IDA name or are named sub_<ADDR>.

    python3 tools/audit/patterns/funcs.py [--bin ios_runtime] [--ida DIR] [-o funcs.json]

Output: [[start, name, [[chunk_start, chunk_end], ...]], ...] (integers), the format the
scanner reads.
"""
import argparse, glob, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, TOOLS); sys.path.insert(0, os.path.join(TOOLS, "locate"))
import dpenv, dpbuild
from macho import MachO, thin


def names_for(bi):
    out = {v: k for k, v in bi.symbols().items()}
    ref = os.path.splitext(bi.path)[0] + ".names.json"
    if os.path.exists(ref):
        js = json.load(open(ref))
        if js.get("sha256") == bi.sha256:
            out.update({int(v, 16): k for k, v in js["functions"].items()})
    return out


def from_ida(d):
    rows = {}
    for p in glob.glob(os.path.join(d, "b*.json")):
        for k, v in json.load(open(p)).items():
            rows[int(k, 16)] = (v["n"], v.get("chunks") or [[int(k, 16), int(k, 16) + v["sz"]]])
    return [[a, n, ch] for a, (n, ch) in sorted(rows.items())]


def from_binary(binpath, bi):
    m = MachO(thin(open(binpath, "rb").read()))
    lo, n = bi.text
    hi = lo + n
    starts = [a for a in m.function_starts() if lo <= a < hi]
    src = "LC_FUNCTION_STARTS"
    if not starts:
        from a64 import Scan
        starts = sorted(Scan(m).starts); src = "a64 scan"
    starts = sorted(set(starts))
    names = names_for(bi)
    out = []
    for i, a in enumerate(starts):
        e = starts[i + 1] if i + 1 < len(starts) else hi
        out.append([a, names.get(a, "sub_%X" % a), [[a, e]]])
    return out, src


def load(binpath=None, ida=None):
    binpath = binpath or dpenv.BIN
    bi = dpbuild.for_binary(binpath)
    if ida:
        names = names_for(bi)
        return [[a, names.get(a, n), ch] for a, n, ch in from_ida(ida)], "IDA export"
    return from_binary(binpath, bi)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", default=dpenv.BIN)
    ap.add_argument("--ida", help="directory written by tools/audit/coverage/ida_functions.py")
    ap.add_argument("-o", "--out", default=dpenv.work("audit", "patterns", "funcs.json"))
    a = ap.parse_args()
    fs, src = load(a.bin, a.ida)
    os.makedirs(os.path.dirname(os.path.abspath(a.out)), exist_ok=True)
    json.dump(fs, open(a.out, "w"))
    print("%d functions from %s -> %s" % (len(fs), src, a.out))


if __name__ == "__main__":
    main()
