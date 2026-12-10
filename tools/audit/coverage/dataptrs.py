#!/usr/bin/env python3
"""Function pointers stored in __DATA, from the binary and the IDA function export.

A slot is every rebased pointer (LC_DYLD_INFO rebase opcodes) in a section of the __DATA
segment other than __got whose target is the start of an IDB function (funcs/b*.json
written by ida_functions.py). Each slot gets a table label: the nearest address at or
before the slot, inside the same section and at most 4 KiB away, that code references
(an `x` reference in the function export): a block literal whose invoke pointer is the
slot, a vtable, the matcher table, a nanopb descriptor. If code references nothing there,
the label is the start of the section (__mod_init_func, __interpose, ObjC method lists,
which are reached as entry points). reach.py links a function that references a label or
a slot to the targets behind it.

    python3 tools/audit/coverage/dataptrs.py [--bin ios_runtime] [--dir DIR]

Writes <dir>/dataptrs.json, one row per slot:
  [section, slot, target, target_name, "", [label, ""], [code addresses referencing the slot]]
(hex strings without 0x; the empty strings are IDA names, which this tool does not know).
"""
import argparse, bisect, collections, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, TOOLS); sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(TOOLS, "locate"))
import json
import dpenv, dpbuild
from macho import MachO, thin
import reach

WINDOW = 0x1000
SKIP = ("__got",)


def build(binpath, F):
    m = MachO(thin(open(binpath, "rb").read()))
    bi = dpbuild.for_binary(binpath, required=False)
    dlo, dsz = bi.segment("__DATA")[:2]
    refd = collections.defaultdict(set)   # referenced address -> code addresses (functions)
    for f, v in F.items():
        for e in v["e"]:
            if e[0] == "x":
                refd[int(e[1:], 16)].add(f)
    rebased = m.rebased_targets()
    for slot, tgt in rebased.items():     # data references count too (vtables listed in other tables)
        refd.setdefault(tgt, set())
    refs_sorted = sorted(refd)
    rows = []
    for slot, tgt in sorted(rebased.items()):
        if not (dlo <= slot < dlo + dsz) or tgt not in F:
            continue
        sname = (m.section_of(slot) or ",?").split(",", 1)[1]
        if sname in SKIP:
            continue
        sa = section_start(m, slot)
        i = bisect.bisect_right(refs_sorted, slot) - 1
        label = sa
        if i >= 0 and refs_sorted[i] >= max(sa, slot - WINDOW):
            label = refs_sorted[i]
        xr = sorted("%x" % f for f in refd.get(slot, ()))
        rows.append([sname, "%x" % slot, "%x" % tgt, F[tgt]["n"], "", ["%x" % label, ""], xr])
    return rows


def section_start(m, va):
    for a, n in m.sections().values():
        if a <= va < a + n:
            return a
    return va


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--bin", default=dpenv.BIN)
    ap.add_argument("--dir", default=dpenv.work("audit", "coverage"))
    a = ap.parse_args()
    F = reach.load_funcs(a.dir)
    rows = build(a.bin, F)
    json.dump(rows, open(os.path.join(a.dir, "dataptrs.json"), "w"), indent=0)
    c = collections.Counter(r[0] for r in rows)
    print("%d function pointers in data: %s" % (len(rows), ", ".join("%s %d" % kv for kv in sorted(c.items()))))


if __name__ == "__main__":
    main()
