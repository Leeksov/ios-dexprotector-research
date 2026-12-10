#!/usr/bin/env python3
"""Robustness checks for the locator.

usage: selftest.py <ios_runtime> [--ref-build data/build/<id>.json] [--sigs data/build/<id>.sigs.json]

1. slide invariance: the locator output is identical for two emulation slides.
2. literal audit: no integer literal in tools/locate/*.py equals an address located in the
   reference build file (symbols, globals, white-box inputs, string sites).
3. agreement: every symbol and global the locator finds without names equals the reference value.
4. signature robustness: the reference signatures are degraded (a fraction of tokens and call
   edges removed, seed 1) and matched again; precision and recall over named functions are reported.
"""
import argparse, ast, copy, glob, json, os, random, sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
from locate import Locator      # noqa: E402
import sigs                     # noqa: E402

DEF = os.path.join(REPO, "data", "build", "20261106-202612031342")


def literal_audit(addrs):
    hits = []
    for f in sorted(glob.glob(os.path.join(HERE, "*.py"))):
        for node in ast.walk(ast.parse(open(f).read())):
            if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
                if node.value in addrs:
                    hits.append("%s:%d %#x" % (os.path.basename(f), node.lineno, node.value))
    return hits


def degrade(ref, frac, rng):
    r = copy.deepcopy(ref)
    for v in r["functions"].values():
        v["t"] = [t for t in v["t"] if rng.random() >= frac]
        v["c"] = [c for c in v["c"] if rng.random() >= frac]
    return r


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("--ref-build", default=DEF + ".json")
    ap.add_argument("--sigs", default=DEF + ".sigs.json")
    a = ap.parse_args()
    ok = True
    ref = json.load(open(a.ref_build))

    outs = []
    for base in (0x100000000, 0x2340000000):
        L = Locator(a.binary, emulate=True, base=base, log=lambda s: None).run(a.sigs)
        outs.append((L, json.dumps(L.to_json(), sort_keys=True)))
    same = outs[0][1] == outs[1][1]
    print("1. slide invariance (0x100000000 vs 0x2340000000): %s" % ("identical" if same else "DIFFERENT"))
    ok &= same
    L = outs[0][0]

    addrs = set()
    for k in ("symbols", "data"):
        addrs |= set(int(v, 16) for v in ref[k].values())
    addrs |= set(int(v[0], 16) for v in ref["blobs"].values())
    addrs |= set(int(s[0], 16) for s in ref["string_sites"])
    addrs = {x for x in addrs if x >= 0x1000}
    hits = literal_audit(addrs)
    print("2. literal audit: %d integer literals equal to a located address%s" % (len(hits), (": " + ", ".join(hits)) if hits else ""))
    ok &= not hits

    js = L.to_json()
    bad, n = [], 0
    for k in ("symbols", "data"):
        for name, v in js[k].items():
            if name in ref[k]:
                n += 1
                if ref[k][name] != v:
                    bad.append((name, v, ref[k][name]))
    ss = js["string_sites"] == ref["string_sites"]
    print("3. agreement with %s: %d/%d names equal, string sites %s" % (os.path.basename(a.ref_build), n - len(bad), n,
                                                                      "equal" if ss else "DIFFERENT"))
    for b in bad:
        print("   mismatch %s: located %s, reference %s" % b)
    ok &= not bad and ss

    feats = sigs.features(L)
    sref = json.load(open(a.sigs))
    truth = {v["name"]: int(k, 16) for k, v in sref["functions"].items() if v["name"]}
    print("4. signature robustness (named functions: %d)" % len(truth))
    for frac in (0.0, 0.2, 0.4, 0.6):
        found, gl, st = sigs.match(feats, L, degrade(sref, frac, random.Random(1)))
        right = sum(1 for n_, a_ in found.items() if truth.get(n_) == a_)
        print("   %3d%% of tokens and edges removed: %3d matched, %3d correct (precision %.3f, recall %.3f)" % (
            frac * 100, len(found), right, right / max(len(found), 1), right / len(truth)))
    print("PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
