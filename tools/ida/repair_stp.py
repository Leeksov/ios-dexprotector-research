import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
# Repair for the earlier deflat.py patches: a CFF state store done with STP (state slot + a real variable)
# was classified as a pure state store and removed together with the producers of the second register.
# This restores the non-slot half store (and its dropped producers) at the original position.
import sys, json, os
P = dpenv.WORK
A = dpenv.WORK
if A not in sys.path: sys.path.insert(0, A)
if P not in sys.path: sys.path.insert(0, P)
import idc, idautils, ida_funcs, ida_bytes
import deflat
from deflat import relocate, Fail, enc_b, enc_bcond
NOP = 0xD503201F

def orig(ea): return sum(ida_bytes.get_original_byte(ea + i) << (8 * i) for i in range(4))
def cur(ea): return ida_bytes.get_dword(ea)
def sx(v, b): return v - (1 << b) if v & (1 << (b - 1)) else v

def dec_ldst_w(w):
    """(base, off, size, rt, is_load) for LDR/STR/LDUR/STUR W/X imm forms, else None."""
    if (w & 0xBFC00000) == 0xB9400000 or (w & 0xBFC00000) == 0xB9000000:   # LDR/STR unsigned imm
        sz = 8 if w >> 30 & 1 else 4
        return ((w >> 5) & 31, ((w >> 10) & 0xfff) * sz, sz, w & 31, bool(w >> 22 & 1))
    if (w & 0xBFE00C00) == 0xB8400000 or (w & 0xBFE00C00) == 0xB8000000:   # LDUR/STUR
        sz = 8 if w >> 30 & 1 else 4
        return ((w >> 5) & 31, sx((w >> 12) & 0x1ff, 9), sz, w & 31, bool(w >> 22 & 1))
    return None

def dec_stp(w):
    if (w & 0x7FC00000) != 0x29000000: return None     # STP W/X signed offset (opc bit31 selects X)
    is64 = w >> 31 & 1; sz = 8 if is64 else 4
    return dict(is64=is64, sz=sz, off=sx((w >> 15) & 0x7f, 7) * sz, rt2=(w >> 10) & 31, rn=(w >> 5) & 31, rt=w & 31)

def enc_str(rt, rn, off, sz):
    if off >= 0 and off % sz == 0 and off // sz < 4096:
        return (0xF9000000 if sz == 8 else 0xB9000000) | ((off // sz) << 10) | (rn << 5) | rt
    if -256 <= off < 256:
        return (0xF8000000 if sz == 8 else 0xB8000000) | ((off & 0x1ff) << 12) | (rn << 5) | rt
    return None

def groups_in(f, mine):
    out = []; g = None
    for ea in range(f.start_ea, f.end_ea, 4):
        if cur(ea) != orig(ea) and ea not in mine:
            if g and ea == g[1]: g[1] = ea + 4
            else: g = [ea, ea + 4]; out.append(g)
    return out

def regs_of_word_at(ea_orig_word, ea):
    """reads/writes of an original word: temporarily decode via a scratch: use IDA decode on patched? -> use
    simple encodings only (we only need defs of one register)."""
    return None

def plan_site(a, st):
    f = ida_funcs.get_func(a)
    mine = set(int(e["ea"], 16) for e in json.load(open(A + "/patches.json")))
    g = next((g for g in groups_in(f, mine) if g[0] <= a < g[1]), None)
    if g is None: raise Fail("nogroup")
    stp = dec_stp(orig(a))
    if stp is None: raise Fail("notstp")
    # slot offset from the dispatcher head's original load
    rs = st.get("%x" % f.start_ea)
    hbs = [r.get("hb") for r in rs if r.get("hb")]
    slot = None
    for hb in hbs:
        for k in range(4):
            d = dec_ldst_w(orig(hb + 4 * k))
            if d and d[4]:
                if d[0] == stp["rn"] and d[1] in (stp["off"], stp["off"] + stp["sz"]): slot = d[1]
                break
        if slot is not None: break
    if slot is None: raise Fail("noslot")
    if slot == stp["off"]: oreg, ooff = stp["rt2"], stp["off"] + stp["sz"]
    else: oreg, ooff = stp["rt"], stp["off"]
    # align original region with new words
    o_eas = list(range(g[0], g[1])) [::4]
    news = [(ea, cur(ea)) for ea in range(g[0], g[1], 4)]
    # region continues to block end (unchanged words may follow); extend news through the first branch after g
    j = 0; kept_map = {}; dropped = []
    for ea in range(g[0], g[1], 4):
        o = orig(ea)
        matched = False
        if j < len(news):
            na, nw = news[j]
            try: rl = relocate(o, ea, na)
            except Fail: rl = None
            if nw == o or nw == rl:
                kept_map[ea] = na; j += 1; matched = True
        if not matched: dropped.append(ea)
    # position in new sequence where the STP executed
    pos = None
    for ea in range(a + 4, g[1], 4):
        if ea in kept_map: pos = kept_map[ea]; break
    if pos is None:
        # STP was after the last kept insn: insert before the first branch of the new words
        for na, nw in news:
            if deflat.is_b(nw) or deflat.is_bcond(nw): pos = na; break
    if pos is None: raise Fail("nopos")
    # producers of oreg among dropped instructions (backward, within region, before STP)
    need = {oreg} if oreg != 31 else set()
    reinsert = []
    for ea in range(a - 4, g[0] - 4, -4):
        if not need: break
        o = orig(ea)
        rd = o & 31
        # we only handle simple producers: MOVZ/MOVN/MOVK/ORR-reg(MOV)/ADD/SUB imm (W or X)
        top = o & 0x7F800000
        is_movz = (o & 0x7F800000) == 0x52800000; is_movn = (o & 0x7F800000) == 0x12800000
        is_movk = (o & 0x7F800000) == 0x72800000
        is_mov_reg = (o & 0x7FE0FFE0) == 0x2A0003E0
        is_addsub_imm = (o & 0x1F000000) == 0x11000000
        writes = rd if (is_movz or is_movn or is_movk or is_mov_reg or is_addsub_imm) else None
        if writes is None:
            # unknown instruction: if it may write oreg we cannot be sure -> check via IDA on current code not possible
            if ea in kept_map: continue
            # dropped and unknown: conservative check on Rd field
            if (o & 31) in need: raise Fail("unk_producer@%x" % ea)
            continue
        if writes not in need: continue
        if ea in kept_map:
            if not is_movk: need.discard(writes)
            continue
        reinsert.insert(0, ea)
        srcr = (o >> 16) & 31 if is_mov_reg else ((o >> 5) & 31 if is_addsub_imm else None)
        if srcr is not None and srcr != 31:
            for e2 in range(ea + 4, a, 4):
                if e2 in kept_map and (orig(e2) & 31) == srcr: raise Fail("src_redef@%x" % ea)
        if is_mov_reg: need.discard(writes); need.add((o >> 16) & 31)
        elif is_addsub_imm: need.discard(writes) if ((o >> 5) & 31) != writes else None; need.add((o >> 5) & 31)
        elif is_movk: pass
        else: need.discard(writes)
    need.discard(31)
    if need and any(True for _ in [0]):
        # remaining needed regs come from before the region or kept producers -> must not be redefined by kept
        # instructions between region start and pos (checked loosely: Rd field of kept words)
        for ea in range(g[0], a, 4):
            if ea in kept_map and (orig(ea) & 31) in need and ea not in reinsert:
                pass
    s = enc_str(oreg, stp["rn"], ooff, stp["sz"])
    if s is None: raise Fail("enc")
    ins = [(ea, orig(ea)) for ea in reinsert] + [(None, s)]
    return dict(f=f.start_ea, g=g, pos=pos, ins=ins, oreg=oreg, ooff=ooff, news=news)

def build_patch(pl, alloc):
    g = pl["g"]; pos = pl["pos"]; ins = pl["ins"]
    # words from pos to the end of the group (and beyond, up to the terminating branch(es))
    tail = []
    ea = pos
    f = ida_funcs.get_func(pos)
    while ea < f.end_ea:
        w = cur(ea); tail.append((ea, w))
        if deflat.is_b(w): break
        ea += 4
    else: raise Fail("notail")
    end_ea = tail[-1][0] + 4
    # count NOP padding right after the tail
    pad = 0; e2 = end_ea
    while cur(e2) == NOP and e2 < f.end_ea and e2 < g[1] + 64: pad += 1; e2 += 4
    words = []
    p = pos
    def emit(w, src):
        nonlocal p
        if src is not None:
            w = relocate(w, src, p)
        words.append((p, w)); p += 4
    if pad >= len(ins):
        for sea, w in ins: emit(w, sea)
        for tea, w in tail:
            if deflat.is_bcond(w):
                t = tea + (sx((w >> 5) & 0x7ffff, 19) * 4); emit(enc_bcond(p, t, w & 0xF), None)
            elif deflat.is_b(w):
                t = tea + (sx(w & 0x3ffffff, 26) * 4); emit(enc_b(p, t), None)
            else: emit(w, tea)
        return words, False
    # trampoline: region gets B tramp at pos, tramp: ins + tail (relocated)
    n = len(ins) + len(tail)
    ta = alloc.take(n, pos)
    if ta is None: raise Fail("notramp")
    words = [(pos, enc_b(pos, ta))]
    p = ta
    for sea, w in ins: emit(w, sea)
    for tea, w in tail:
        if deflat.is_bcond(w):
            t = tea + (sx((w >> 5) & 0x7ffff, 19) * 4); emit(enc_bcond(p, t, w & 0xF), None)
        elif deflat.is_b(w):
            t = tea + (sx(w & 0x3ffffff, 26) * 4); emit(enc_b(p, t), None)
        else: emit(w, tea)
    # rest of old tail after pos becomes dead
    return words, True

def apply_all(sites, st):
    import deflat2, ida_xref
    L = json.load(open(A + "/patches.json"))
    allocs = {}; out = []
    for a in sites:
        try:
            pl = plan_site(a, st)
            f = ida_funcs.get_func(a)
            al = allocs.setdefault(f.start_ea, deflat2.Alloc(f))
            ws, tr = build_patch(pl, al)
            lo = pl["pos"] + 4; hi = max(e for e, w in ws) + 4
            if not tr:
                for x in range(lo, hi, 4):
                    for xr in idautils.XrefsTo(x, 0):
                        if xr.type != ida_xref.fl_F and not (pl["pos"] <= xr.frm < hi): raise Fail("inbound@%x" % x)
            for e, w in ws:
                old = cur(e)
                if old == w: continue
                ida_bytes.patch_dword(e, w)
                L.append(dict(ea="%x" % e, old="%08x" % old, new="%08x" % w, kind="stpfix", func="%x" % f.start_ea,
                              note="restore non-slot half of STP @%x dropped by deflat.py" % a))
            idc.set_cmt(pl["pos"] if not tr else pl["pos"], "restored store dropped by earlier CFF patch (STP @%x)" % a, 0)
            out.append("%x OK" % a)
        except Exception as e:
            out.append("%x FAIL %s" % (a, e))
    open(A + "/patches.json", "w").write(json.dumps(L))
    return out
