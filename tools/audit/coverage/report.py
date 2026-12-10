#!/usr/bin/env python3
"""Coverage report: classify every reachable function (offline, after reach.py).

Splits the IDB functions into import stubs, 4-byte BRK #1 separators and real __text
functions; splits the reachable ones into library code (data/audit/library_ranges.json)
and protector code; classifies protector functions by name prefix or by the manual table
in data/audit/coverage_classes.json; and marks each one as inventoried when its name or
address appears in the docs (or the manual entry names a chapter or inventory id).

    python3 tools/audit/coverage/report.py [--dir DIR] [--check docs/12-coverage.md]

Writes <dir>/coverage.md (counts), <dir>/table.md (one row per protector function) and
<dir>/unreachable.txt. --check compares the counts with docs/12-coverage.md and exits
non-zero on a difference.
"""
import argparse, collections, glob, json, os, re, sys
HERE = os.path.dirname(os.path.abspath(__file__))
TOOLS = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, TOOLS); sys.path.insert(0, HERE)
import dpenv, dpbuild
import reach as R_

REPO = os.path.dirname(TOOLS)


def ref_names(bi):
    p = os.path.splitext(bi.path)[0] + ".names.json"
    if os.path.exists(p):
        js = json.load(open(p))
        if js.get("sha256") == bi.sha256:
            return {int(v, 16): k for k, v in js["functions"].items()}
    return {}


def inventory_text():
    t = ""
    for p in sorted(glob.glob(os.path.join(REPO, "docs", "*.md"))):
        t += open(p, encoding="utf-8").read().lower()
    return t


class Classes:
    def __init__(self, bi):
        lib = json.load(open(dpenv.data("audit", "library_ranges.json")))
        cls = json.load(open(dpenv.data("audit", "coverage_classes.json")))
        same = lib["build"] == bi.protector_build
        self.ranges = [(int(a, 16), int(b, 16), n) for a, b, n in lib["ranges"]] if same else []
        self.lib_rules = lib["name_rules"]
        self.manual = {int(k, 16): v for k, v in cls["manual"].items()} if cls["build"] == bi.protector_build else {}
        self.rules = cls["name_rules"]; self.default = cls["default"]

    def library(self, a, n):
        for lo, hi, lab in self.ranges:
            if lo <= a < hi:
                return lab
        if n.startswith("lib_") or n == "mbedtls_net_connect":
            for k, lab in self.lib_rules:
                if k in n:
                    return lab
            return "library"
        return None

    def classify(self, a, n):
        if a in self.manual:
            return self.manual[a]
        for prefixes, lab in self.rules:
            if n.startswith(tuple(prefixes)):
                return lab
        return self.default


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--dir", default=dpenv.work("audit", "coverage"))
    ap.add_argument("--bin", default=dpenv.BIN, help="binary, to pick the build file (default DP_BIN)")
    ap.add_argument("--check", help="docs/12-coverage.md to compare with")
    a = ap.parse_args()
    bi = dpbuild.for_binary(a.bin, required=False) if os.path.exists(a.bin) else dpbuild.load()
    F = R_.load_funcs(a.dir)
    dp = json.load(open(os.path.join(a.dir, "dataptrs.json")))
    E, entries = R_.build(F, dp)
    R = R_.reachable(E, entries)
    for k, v in ref_names(bi).items():
        if k in F:
            F[k]["n"] = v
    ta, ts = bi.text
    sa, ss = bi.section("__TEXT,__stubs")
    stubs = [f for f in F if sa <= f < sa + ss]
    text = [f for f in F if ta <= f < ta + ts]
    seps = [f for f in text if F[f]["sz"] <= 4]
    real = [f for f in text if F[f]["sz"] > 4]
    C = Classes(bi)
    inv = inventory_text()
    libcnt = collections.Counter(); rows = []; unreach = collections.Counter(); unrows = []
    for f in sorted(real):
        n = F[f]["n"]; lib = C.library(f, n)
        if f not in R:
            unreach[lib or "protector"] += 1
            unrows.append("0x%X %s %d %s" % (f, n, F[f]["sz"], lib or "protector"))
            continue
        if lib:
            libcnt[lib] += 1; continue
        c = C.classify(f, n)
        ininv = n.lower() in inv or ("0x%x" % f) in inv or (f in C.manual and "[" in C.manual[f])
        rows.append((f, n, F[f]["sz"], c, ininv))
    svc_sites = collections.Counter(); mrs = []; have_sites = all("sys" in v for v in F.values())
    for f in F:
        if have_sites:
            for ea, ft in F[f]["sys"]:
                if ft.startswith("SVC"):
                    svc_sites[f] += 1
                if ft.startswith(("MRS", "MSR")):
                    mrs.append((f, ft))
        else:
            for ft in F[f]["f"]:
                if ft.startswith("SVC"):
                    svc_sites[f] += 1
                if ft.startswith(("MRS", "MSR")):
                    mrs.append((f, ft))
    sec_cnt = collections.Counter(x[0] for x in dp)
    entry_cnt = collections.Counter(x[0] for x in dp if x[0] in R_.ENTRY_SECTIONS)
    got = collections.OrderedDict([
        ("functions in the IDB", len(F)), ("import stubs", len(stubs)), ("BRK #1 separators", len(seps)),
        ("__text functions", len(real)), ("reachable", sum(1 for f in real if f in R)),
        ("unreachable", sum(unreach.values())), ("library", sum(libcnt.values())), ("protector", len(rows)),
        ("data pointers", len(dp)), ("constructors", entry_cnt["__mod_init_func"]), ("interpose hooks", entry_cnt["__interpose"]),
        ("ObjC methods", entry_cnt["__objc_const"]), ("functions with SVC", len(svc_sites)),
    ])
    for k, v in sorted(libcnt.items()):
        got["library: " + k] = v
    for k, v in sorted(unreach.items()):
        got["unreachable: " + k] = v
    L = ["# Coverage", "", "| | Count |", "|---|---|"] + ["| %s | %d |" % kv for kv in got.items()]
    coarse = collections.Counter("manual classification" if r[0] in C.manual else r[3] for r in rows)
    L += ["", "Protector functions by class:", ""] + ["* %s: %d" % kv for kv in coarse.most_common()]
    L += ["", "Protector functions whose name or address is not in the docs: %d (checks among them: %d)"
          % (sum(1 for r in rows if not r[4]), sum(1 for r in rows if not r[4] and r[3] == "CHECK"))]
    L += ["", "Functions with SVC: " + ", ".join("%s x%d" % (F[f]["n"], c) for f, c in sorted(svc_sites.items()))]
    L += ["MRS / MSR: " + ", ".join("%s in %s" % (ft, F[f]["n"]) for f, ft in sorted(mrs))]
    os.makedirs(a.dir, exist_ok=True)
    open(os.path.join(a.dir, "coverage.md"), "w").write("\n".join(L) + "\n")
    with open(os.path.join(a.dir, "table.md"), "w") as o:
        o.write("| Address | Name | Size | Class | In docs |\n|---|---|---|---|---|\n")
        for f, n, s, c, i in rows:
            o.write("| 0x%X | `%s` | %d | %s | %s |\n" % (f, n.replace("|", "\\|"), s, c, "yes" if i else "no"))
    open(os.path.join(a.dir, "unreachable.txt"), "w").write("\n".join(unrows) + "\n")
    print("\n".join(L))
    if a.check:
        sys.exit(check(a.check, got, sum(svc_sites.values()) if have_sites else None, len(mrs)))


def num(s):
    return int(s.replace(" ", "").replace(" ", ""))


def check(path, got, nsvc, nmrs):
    t = open(path, encoding="utf-8").read()
    want = {}
    pats = {"functions in the IDB": r"\| functions in the IDB \| ([\d ]+) \|", "import stubs": r"\| import stubs \| ([\d ]+) \|",
            "BRK #1 separators": r"\| `BRK #1` separators \| ([\d ]+) \|", "reachable": r"\| reachable \| ([\d ]+) \|",
            "unreachable": r"\| unreachable \| ([\d ]+) ", "library": r"(\d[\d ]*) library", "protector": r"(\d[\d ]*) protector functions",
            "data pointers": r"(\d[\d ]*) function pointers in data", "constructors": r"(\d+) constructors",
            "interpose hooks": r"(\d+) __interpose hooks", "ObjC methods": r"(\d+) ObjC methods",
            "library: mbedTLS": r"mbedTLS (\d+)", "library: Licel Alice SDK": r"Licel Alice SDK (\d+)",
            "library: libc-like": r"libc-like (\d+)", "library: compiler-rt": r"compiler-rt (\d+)",
            "library: white-box": r"white-box (\d+)", "functions with SVC": r"raw syscalls sit in (\d+)"}
    bad = 0
    for k, p in pats.items():
        m = re.search(p, t)
        if not m:
            print("doc: no value for %r" % k); bad += 1; continue
        w = num(m.group(1)); g = got.get(k)
        ok = w == g
        bad += not ok
        print("%-28s doc %-6s computed %-6s %s" % (k, w, g, "ok" if ok else "MISMATCH"))
    m = re.search(r"All (\d+) raw syscalls", t)
    if m and nsvc is not None:
        ok = num(m.group(1)) == nsvc; bad += not ok
        print("%-28s doc %-6s computed %-6s %s" % ("SVC sites", m.group(1), nsvc, "ok" if ok else "MISMATCH"))
    print("doc check: %d mismatches" % bad)
    return 1 if bad else 0


if __name__ == "__main__":
    main()
