import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
import json, idc, ida_bytes, ida_funcs
A = dpenv.WORK
CC = {"EQ": 0, "NE": 1, "CS": 2, "HS": 2, "CC": 3, "LO": 3, "MI": 4, "PL": 5, "VS": 6, "VC": 7, "HI": 8, "LS": 9,
      "GE": 10, "LT": 11, "GT": 12, "LE": 13}
def B(a, t): return 0x14000000 | (((t - a) >> 2) & 0x3ffffff)
def BC(a, t, c): return 0x54000000 | ((((t - a) >> 2) & 0x7ffff) << 5) | CC[c]
def apply(func, items, note):
    """items: list of (ea, word). Logged as kind 'manual'."""
    L = json.load(open(A + "/patches.json"))
    for ea, w in items:
        old = ida_bytes.get_dword(ea)
        if old == w: continue
        ida_bytes.patch_dword(ea, w)
        L.append(dict(ea="%x" % ea, old="%08x" % old, new="%08x" % w, kind="manual", func="%x" % func, note=note))
    open(A + "/patches.json", "w").write(json.dumps(L))
    ida_funcs.reanalyze_function(ida_funcs.get_func(func))
