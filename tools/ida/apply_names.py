"""Apply the names located by tools/locate/locate.py to the IDB (run inside IDA).

Takes the build file that matches the input file (by sha256; DP_BUILD overrides). Only
default names (sub_*, loc_*, qword_*, ...) are replaced, so manual names are kept.
"""
import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv, dpbuild
import json, idc, ida_name, ida_nalt, ida_funcs
_h = ida_nalt.retrieve_input_file_sha256()
BI = dpbuild.for_sha256(_h.hex() if isinstance(_h, bytes) else str(_h).lower(), required=False)
DEFAULT = ("sub_", "loc_", "nullsub_", "j_", "qword_", "dword_", "word_", "byte_", "unk_", "off_", "stru_", "xmmword_")
res = {"set": 0, "kept": 0, "build": BI.path}
items = list(BI.symbols().items()) + list(BI._data.items())
for name, ea in items:
    cur = idc.get_name(ea) or ""
    if cur == name:
        continue
    if cur and not cur.startswith(DEFAULT):
        res["kept"] += 1
        continue
    if ida_name.set_name(ea, name, ida_name.SN_NOWARN | ida_name.SN_NOCHECK | ida_name.SN_FORCE):
        res["set"] += 1
json.dump(res, open(dpenv.work("apply_names.json"), "w"), indent=0)
print(res)
