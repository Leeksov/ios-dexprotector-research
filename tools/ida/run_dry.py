import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
import sys, importlib, json, traceback
P = dpenv.WORK
if P not in sys.path: sys.path.insert(0, P)
import deflat; importlib.reload(deflat)
def go(funcs, apply=False, out="dry.txt"):
    lines = []
    for f in funcs:
        try:
            for r in deflat.deflatten(f, apply=apply):
                if "err" in r: lines.append("%x ERR %s" % (f, r["err"])); continue
                lines.append("%x hb=%x srcs=%d ok=%d full=%s words=%d fails=%s" % (
                    f, r["hb"], r["srcs"], r["ok"], r["full"], r["nwords"],
                    [("%x" % a, b) for a, b in r["fails"]][:6]))
        except Exception as e:
            lines.append("%x EXC %s" % (f, traceback.format_exc().splitlines()[-1]))
    open(P + "/" + out, "w").write("\n".join(lines) + "\n")
