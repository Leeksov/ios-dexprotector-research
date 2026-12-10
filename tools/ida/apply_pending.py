import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
import json, idc, ida_name
res=[]
for a,n,c in json.load(open(dpenv.data("idb", "pending_renames.json"))):
    ea=int(a,16); cur=idc.get_name(ea)
    if cur.startswith(("dp_","hook_","+[","-[")): res.append((a,"skip",cur)); continue
    ok=ida_name.set_name(ea,n,ida_name.SN_NOWARN|ida_name.SN_FORCE)
    if c: idc.set_func_cmt(ea,c,1)
    res.append((a,ok,cur))
json.dump(res,open(dpenv.work("apply_pending.json"),"w"))
