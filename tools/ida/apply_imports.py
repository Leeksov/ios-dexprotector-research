import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
import json, idc, idautils, ida_name, ida_bytes, ida_typeinf, ida_funcs, ida_nalt
m = {int(k, 16): v for k, v in json.load(open(dpenv.data("maps", "got_map.json"))).items()}
til = ida_typeinf.get_idati()
def named_tif(n):
    t = ida_typeinf.tinfo_t()
    for cand in (n, "_" + n):
        if t.get_named_type(til, cand): return t
    return None
log = {"stubs": 0, "slots": 0, "typed": 0, "untyped": []}
# GOT slots
for a, n in m.items():
    if n.startswith("?"): continue
    ida_name.set_name(a, "__imp_" + n, ida_name.SN_NOWARN | ida_name.SN_FORCE)
    ida_bytes.create_qword(a, 8, True)
    log["slots"] += 1
# stubs: ADRP X16; LDR X16,[X16,#off]; BR X16
ea = 0x19AD9C
while ea < 0x19B810:
    w0 = ida_bytes.get_dword(ea); w1 = ida_bytes.get_dword(ea + 4)
    if (w0 & 0x9F00001F) == 0x90000010:
        immlo = (w0 >> 29) & 3; immhi = (w0 >> 5) & 0x7FFFF; imm = (immhi << 2) | immlo
        if imm & (1 << 20): imm -= 1 << 21
        page = (ea & ~0xFFF) + (imm << 12)
        off = ((w1 >> 10) & 0xFFF) * 8
        slot = page + off
        n = m.get(slot)
        if n and not n.startswith("?"):
            ida_name.set_name(ea, n, ida_name.SN_NOWARN | ida_name.SN_FORCE)
            f = ida_funcs.get_func(ea)
            if f: f.flags |= ida_funcs.FUNC_THUNK; ida_funcs.update_func(f)
            t = named_tif(n)
            if t is not None and t.is_func():
                if ida_typeinf.apply_tinfo(ea, t, ida_typeinf.TINFO_DEFINITE): log["typed"] += 1
                pt = ida_typeinf.tinfo_t(); pt.create_ptr(t)
                ida_typeinf.apply_tinfo(slot, pt, ida_typeinf.TINFO_DEFINITE)
            else:
                log["untyped"].append(n)
            log["stubs"] += 1
    ea += 12
json.dump(log, open(dpenv.work("apply_imports.json"), "w"), indent=0)
