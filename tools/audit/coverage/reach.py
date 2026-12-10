#!/usr/bin/env python3
"""Reachability of every IDB function from the image's entry points (offline).

Inputs (written inside IDA by ida_functions.py and ida_dataptrs.py, default
$DP_WORK/audit/coverage/):
  funcs/b*.json   functions with their references
  dataptrs.json   function pointers stored in __DATA

Graph edges of a function F:
  * code references (BL / B) and address-taken references (ADR / ADRP+ADD to a
    function start) to other functions;
  * a data reference from F to a slot or to the head of a data item that holds
    function pointers adds an edge to every pointer of that item (vtables, ObjC method
    lists, block literals, nanopb descriptors);
  * a code reference from F to a slot adds an edge to its target.
Entry points: the targets of __mod_init_func, __interpose and __objc_const (ObjC method
IMPs). Callbacks registered at run time (dyld, dispatch, timers, notifications, pthread,
fishhook) are address-taken in a reachable function and so are reached through the
second rule.

    python3 tools/audit/coverage/reach.py [--dir DIR]

Writes <dir>/reach.json: {"entries": [...], "reachable": [...], "edges": {f: [targets]}}
and prints the counts.
"""
import argparse, bisect, collections, glob, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(os.path.dirname(HERE)))
import dpenv

ENTRY_SECTIONS = ("__mod_init_func", "__interpose", "__objc_const")


def load_funcs(d):
    F = {}
    for p in sorted(glob.glob(os.path.join(d, "funcs", "b*.json"))):
        F.update({int(k, 16): v for k, v in json.load(open(p)).items()})
    if not F:
        raise SystemExit("no function export in %s/funcs (run ida_functions.py inside IDA)" % d)
    return F


def build(F, dp):
    grp = collections.defaultdict(set)       # slot or item head -> targets
    slot_ref = collections.defaultdict(set)  # code address referencing a slot -> targets
    for sec, slot, tgt, tname, sname, label, xr in dp:
        t = int(tgt, 16)
        grp[int(slot, 16)].add(t)
        grp[int(label[0], 16)].add(t)
        for s in xr:
            slot_ref[int(s, 16)].add(t)
    starts = sorted(F)
    E = collections.defaultdict(set)
    for a, v in F.items():
        for e in v["e"]:
            k, t = e[0], int(e[1:], 16)
            if k in "cd" and t in F:
                E[a].add(t)
            elif k == "x" and t in grp:
                E[a] |= grp[t]
    for s, ts in slot_ref.items():
        i = bisect.bisect_right(starts, s) - 1
        if i >= 0:
            f = starts[i]
            if any(c0 <= s < c1 for c0, c1 in F[f].get("chunks", [[f, f + F[f]["sz"]]])):
                E[f] |= ts
    entries = sorted({int(x[2], 16) for x in dp if x[0] in ENTRY_SECTIONS})
    return E, entries


def reachable(E, entries):
    R = set(); st = list(entries)
    while st:
        a = st.pop()
        if a in R:
            continue
        R.add(a); st.extend(E[a] - R)
    return R


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", default=dpenv.work("audit", "coverage"))
    a = ap.parse_args()
    F = load_funcs(a.dir)
    dp = json.load(open(os.path.join(a.dir, "dataptrs.json")))
    E, entries = build(F, dp)
    R = reachable(E, entries)
    json.dump({"entries": ["%x" % x for x in entries], "reachable": ["%x" % x for x in sorted(R)],
               "edges": {"%x" % k: ["%x" % t for t in sorted(v)] for k, v in E.items()}},
              open(os.path.join(a.dir, "reach.json"), "w"))
    print("functions %d, data pointers %d, entry points %d, reachable %d (all kinds, see report.py for the split)" % (len(F), len(dp), len(entries), len(R)))


if __name__ == "__main__":
    main()
