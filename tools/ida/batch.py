import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
import sys, importlib, json, time, traceback, os
P = dpenv.WORK
if P not in sys.path: sys.path.insert(0, P)
import idautils, ida_funcs
import deflat

def todo_list():
    out = []
    for f in idautils.Functions():
        fn = ida_funcs.get_func(f)
        if fn.end_ea - fn.start_ea < 96: continue
        out.append(f)
    return out

def run(tag, apply=False, budget=25.0, only=None, reset=False):
    if getattr(deflat, "_loaded_once", False) is False:
        importlib.reload(deflat); deflat._loaded_once = True
    st_path = "%s/state_%s.json" % (P, tag)
    st = {} if reset or not os.path.exists(st_path) else json.load(open(st_path))
    funcs = only if only is not None else todo_list()
    t0 = time.time(); n = 0
    for f in funcs:
        k = "%x" % f
        if k in st: continue
        if time.time() - t0 > budget: break
        try:
            res = deflat.deflatten(f, apply=apply)
            st[k] = [{kk: (vv if kk != "fails" else [("%x" % a, b) for a, b in vv]) for kk, vv in r.items()} for r in res]
        except Exception:
            st[k] = [{"f": f, "exc": traceback.format_exc().splitlines()[-1]}]
        n += 1
        if n % 5 == 0: json.dump(st, open(st_path, "w"))
    json.dump(st, open(st_path, "w"))
    left = sum(1 for f in funcs if "%x" % f not in st)
    open("%s/batch_%s.txt" % (P, tag), "w").write("processed %d this call, done %d, left %d\n" % (n, len(st), left))
    return left
