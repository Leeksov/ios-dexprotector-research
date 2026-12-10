"""Export every IDB function with its references (run inside IDA, resumable).

For each function: name, size, chunks, instruction count, outgoing references and
features. References are classified as
  c<ea>  code reference (BL / B) to another function or to a non-function address
  d<ea>  data reference to the start of another function (address taken: callbacks,
         IMPs, blocks, thread start routines)
  x<ea>  data reference to a non-function address (tables, globals, strings)
Features are system instructions (MRS, MSR, SVC, HVC, SMC, BRK, ISB, SYS) with their
operands and IND for an indirect branch; sys lists every system-instruction site. Imports lists the import / selector / class /
CFString names referenced outside __text.

Each call processes functions for BUDGET seconds and writes one batch file to
$DP_WORK/audit/coverage/funcs/; call again until $DP_WORK/audit/coverage/funcs/state.json
has "done": true. Delete the directory to start over.

    import os; os.environ["DP_TOOLS"] = "/path/to/repo/tools"
    exec(open(os.environ["DP_TOOLS"] + "/audit/coverage/ida_functions.py").read())
"""
import os, sys, json, time
_TOOLS = os.environ.get("DP_TOOLS") or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))   # set DP_TOOLS=<repo>/tools when exec()'d inside IDA
sys.path.insert(0, _TOOLS)
import dpenv
import idautils, ida_funcs, ida_name, ida_segment, idc

BUDGET = float(os.environ.get("DP_IDA_BUDGET", "4.0"))
OUT = dpenv.work("audit", "coverage", "funcs")
os.makedirs(OUT, exist_ok=True)
SYSINS = ("MRS", "MSR", "SVC", "HVC", "SMC", "BRK", "ISB", "SYS", "SYSL", "HLT")
INDIRECT = ("BR", "BLR", "BRAA", "BLRAA", "BRAAZ", "BLRAAZ", "BRAB", "BLRAB")
DEFAULT_PREFIX = ("loc_", "byte_", "word_", "dword_", "qword_", "unk_", "stru_", "off_", "xmmword_", "asc_", "sub_", "a")


def _seg_end(name):
    s = ida_segment.get_segm_by_name(name)
    return (s.start_ea, s.end_ea) if s else (None, None)


TEXT_END = _seg_end("__stubs")[0] or _seg_end("__text")[1]


def _import_name(r):
    if r < TEXT_END:
        return None
    n = ida_name.get_name(r) or ""
    if n.startswith(("selRef", "classRef", "cfstr_", "_OBJC_CLASS_$_")):
        return n
    if not n or n.startswith(DEFAULT_PREFIX):
        return None
    return n.replace("__imp_", "").replace("_ptr", "")


def run():
    st_path = os.path.join(OUT, "state.json")
    st = json.load(open(st_path)) if os.path.exists(st_path) else {"i": 0}
    fs = list(idautils.Functions())
    t0 = time.time(); res = {}; i = st["i"]
    while i < len(fs) and time.time() - t0 < BUDGET:
        ea = fs[i]; f = ida_funcs.get_func(ea)
        edges = set(); feat = set(); imps = set(); sites = []; n = 0
        for h in idautils.FuncItems(ea):
            n += 1
            for r in idautils.CodeRefsFrom(h, 0):
                g = ida_funcs.get_func(r)
                if g and g.start_ea != f.start_ea:
                    edges.add("c%x" % g.start_ea)
                elif not g:
                    edges.add("c%x" % r)
                nm = _import_name(r)
                if nm: imps.add(nm)
            for r in idautils.DataRefsFrom(h):
                g = ida_funcs.get_func(r)
                if g and r == g.start_ea and g.start_ea != f.start_ea:
                    edges.add("d%x" % r)
                elif not g:
                    edges.add("x%x" % r)
                nm = _import_name(r)
                if nm: imps.add(nm)
            m = idc.print_insn_mnem(h)
            if m in SYSINS:
                t = "%s %s,%s" % (m, idc.print_operand(h, 0), idc.print_operand(h, 1))
                feat.add(t); sites.append(["%x" % h, t])
            if m in INDIRECT:
                feat.add("IND")
        chunks = [[s, e] for s, e in idautils.Chunks(ea)]
        res["%x" % ea] = {"n": ida_funcs.get_func_name(ea), "sz": f.size(), "ni": n, "chunks": chunks,
                          "e": sorted(edges), "f": sorted(feat), "sys": sites, "i": sorted(imps)}
        i += 1
    json.dump(res, open(os.path.join(OUT, "b%05d.json" % st["i"]), "w"))
    st.update(i=i, total=len(fs), done=i >= len(fs))
    json.dump(st, open(st_path, "w"))


run()
