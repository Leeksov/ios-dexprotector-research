# Stack-constant decode-table folder for ios_runtime.
# Emulation-driven: explores every block of a function (forcing both sides of conditional branches),
# records decode-loop outputs and every stack read, then rewrites constant table loads to MOVZ/MOVN and
# kills decode loops whose tables are no longer read.
import sys, time, json, os
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
P = dpenv.WORK
A = dpenv.WORK
import idc, idautils, ida_funcs, ida_bytes, ida_gdl, ida_ua
import deflat
from deflat import mn, word, isz, rw, regs_in, regno, Fail, is_bl, is_blr, is_svc, FLAGSET, FLAGUSE
from unicorn import UcError
from unicorn.arm64_const import *

REGS = deflat.REGS
SP0 = deflat.STACK + deflat.STACK_SZ - 0x20000
WLO = SP0 - 0x30000; WHI = SP0 + 0x2000
_W = None
def world():
    global _W
    if _W is None: _W = deflat.World()
    return _W
def reset_world():
    global _W
    _W = None

def xreg(r): return UC_ARM64_REG_SP if r == 31 else REGS[r] if r < 29 else (UC_ARM64_REG_X29 if r == 29 else UC_ARM64_REG_X30)

def is_condbr(w):
    return (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) in (0x34000000, 0x36000000)
def condbr_target(a, w):
    if (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
        off = (w >> 5) & 0x7ffff
        if off & (1 << 18): off -= 1 << 19
    else:
        off = (w >> 5) & 0x3fff
        if off & (1 << 13): off -= 1 << 14
    return a + off * 4

# ---------------- static loop detection ----------------
def find_loops(f):
    """standard decode loops: MOV Xi,#0; CMP Xn,#0; B.EQ skip; t: LDRB Wt,[Xs,Xi] ... STRB Wt,[Xd,Xi]; ADD Xi,Xi,#1; CMP Xi,Xn; B.LT t"""
    loops = []
    for h in idautils.Heads(f.start_ea, f.end_ea):
        if mn(h) != "B.LT": continue
        t = idc.get_operand_value(h, 0)
        if not (0 < h - t <= 80) or mn(t) != "LDRB": continue
        o1 = idc.print_operand(t, 1)
        if "," not in o1: continue
        base, idx = [x.strip("[] ") for x in o1.split(",")[:2]]
        ii = list(idautils.Heads(t, h + 4))
        add, cmp_ = ii[-3], ii[-2]
        if mn(add) != "ADD" or mn(cmp_) != "CMP": continue
        if idc.print_operand(add, 0) != idx or idc.print_operand(add, 1) != idx or idc.get_operand_value(add, 2) != 1: continue
        if idc.print_operand(cmp_, 0) != idx: continue
        n = idc.print_operand(cmp_, 1)
        st = [x for x in ii if mn(x) == "STRB"]
        if len(st) != 1: continue
        so = idc.print_operand(st[0], 1)
        if "," not in so: continue
        dbase, didx = [x.strip("[] ") for x in so.split(",")[:2]]
        if didx != idx: continue
        tr = idc.print_operand(t, 0)
        if idc.print_operand(st[0], 0) != tr: continue
        b3 = idc.prev_head(t, 0); b2 = idc.prev_head(b3, 0); b1 = idc.prev_head(b2, 0)
        if mn(b3) != "B.EQ" or idc.get_operand_value(b3, 0) != h + 4: continue
        if mn(b2) != "CMP" or idc.print_operand(b2, 0) != n or idc.get_operand_value(b2, 1) != 0: continue
        if mn(b1) != "MOV" or idc.print_operand(b1, 0) != idx or idc.get_operand_value(b1, 1) != 0: continue
        loops.append(dict(t=t, h=h, beq=b3, mov=b1, strb=st[0], exit=h + 4, base=regno(base), dbase=regno(dbase),
                          idx=regno(idx), n=regno(n), tr=regno(tr), body=set(ii) | {b1, b2, b3}))
    return loops

# ---------------- exploration ----------------
MAXRUN = 40000; MAXTOT = 600000; STALE = 80

class Explorer:
    """incremental multi-path explorer; call run(deadline) until done."""
    def __init__(self, f, loops):
        import ida_frame
        self.f = f; self.loops = loops
        fc = ida_gdl.FlowChart(f, flags=ida_gdl.FC_PREDS)
        self.bst = set(b.start_ea for b in fc if b.start_ea < b.end_ea)
        self.byload = {L["t"]: L for L in loops}; self.byexit = {}
        for L in loops: self.byexit.setdefault(L["exit"], []).append(L)
        self.loopstrb = set(L["strb"] for L in loops)
        self.R = dict(reads={}, writes={}, tables=[], visited=set(), x29=set(), x19=set(), runs=0, insns=0, err=[], callargs=set(), prov={})
        self.WLO = SP0 - (ida_frame.get_frame_size(f) or 0) - 0x3000; self.WHI = SP0 + 0x400
        w = world(); uc = w.uc
        uc.context_restore(w.base_ctx)
        uc.mem_write(self.WLO, b"\0" * (self.WHI - self.WLO))
        uc.reg_write(UC_ARM64_REG_SP, SP0); uc.reg_write(UC_ARM64_REG_X29, SP0); uc.reg_write(UC_ARM64_REG_LR, 0)
        for r in range(6): uc.reg_write(REGS[r], deflat.SCRATCH + 0x100)
        self.queue = [(f.start_ea, uc.context_save(), bytes(uc.mem_read(self.WLO, self.WHI - self.WLO)), {}, {}, False)]
        self.queued = {f.start_ea}
        self.done = False

    def run(self, deadline):
        w = world(); uc = w.uc; R = self.R; f = self.f
        lo, hi = f.start_ea, f.end_ea; bst = self.bst; byload = self.byload; byexit = self.byexit
        loopstrb = self.loopstrb; WLO, WHI = self.WLO, self.WHI
        queue = self.queue; queued = self.queued
        lastw = {}; pending = {}; st = {}
        def snap():
            return uc.context_save(), bytes(uc.mem_read(WLO, WHI - WLO)), dict(lastw), dict(pending)
        def cb(uc, a):
            st["cur"] = a
            st["n"] += 1; R["insns"] += 1
            if st["n"] > MAXRUN or R["insns"] > MAXTOT: uc.emu_stop(); return
            if not (lo <= a < hi): uc.emu_stop(); return
            if (st["n"] & 511) == 0 and time.time() > deadline:
                c, s_, lw, pd = snap(); queue.append((a, c, s_, lw, pd, True)); st["susp"] = True
                uc.emu_stop(); return
            if a in bst:
                if a in R["visited"]:
                    st["stale"] += 1
                    if st["stale"] > STALE: uc.emu_stop(); return
                else:
                    R["visited"].add(a); st["stale"] = 0
            wd = word(a)
            if a in byload and uc.reg_read(REGS[byload[a]["idx"]]) == 0:
                L = byload[a]
                pending[L["t"]] = (uc.reg_read(xreg(L["dbase"])), uc.reg_read(xreg(L["n"])))
                R.setdefault("srcs", {}).setdefault(L["t"], set()).add(uc.reg_read(xreg(L["base"])))
            if a in byexit:
                for L in byexit[a]:
                    p = pending.pop(L["t"], None)
                    if p and 0 < p[1] <= 256:
                        try: R["tables"].append((L["t"], p[0], bytes(uc.mem_read(p[0], p[1]))))
                        except UcError: pass
                        R.setdefault("exitregs", {}).setdefault(L["t"], set()).add(
                            (uc.reg_read(REGS[L["idx"]]), uc.reg_read(REGS[L["tr"]]), uc.reg_read(UC_ARM64_REG_NZCV) >> 28))
                R["x29"].add(uc.reg_read(UC_ARM64_REG_X29)); R["x19"].add(uc.reg_read(UC_ARM64_REG_X19))
            if is_condbr(wd):
                for s in (condbr_target(a, wd), a + 4):
                    if s not in R["visited"] and s not in queued and lo <= s < hi:
                        queued.add(s); c, s_, lw, pd = snap(); queue.append((s, c, s_, lw, pd, False))
            if is_bl(wd) or is_blr(wd) or is_svc(wd):
                for r in range(8): R["callargs"].add(uc.reg_read(REGS[r]))
                for r in (0, 1): uc.reg_write(REGS[r], 0)
                uc.reg_write(UC_ARM64_REG_PC, a + 4); return
            if wd == 0 or (wd & 0xFFE0001F) == 0xD4200000 or (wd & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
                uc.emu_stop(); return
        def mr(uc, addr, size):
            if WLO <= addr < WHI and size <= 8:
                pc = st["cur"]
                v = int.from_bytes(bytes(uc.mem_read(addr, size)), "little")
                pv = tuple(lastw.get(addr + i) for i in range(size))
                s = R["reads"].setdefault(pc, set())
                if len(s) < 8: s.add((addr, size, v, pv))
                else: s.add(("many",))
                for p in pv:
                    if p is not None: R["prov"].setdefault(pc, set()).add(p)
        def mwh(uc, addr, size):
            if WLO <= addr < WHI:
                pc = st["cur"]
                if pc in loopstrb:
                    for i in range(size): lastw[addr + i] = pc
                else:
                    for i in range(size): lastw.pop(addr + i, None)
                s = R["writes"].setdefault(pc, set())
                if len(s) < 64: s.add((addr, size))
                else: s.add(("many", 0))
        w.cb = cb; w.mr = mr; w.mw = mwh
        try:
            while queue and time.time() < deadline and R["insns"] < MAXTOT:
                pc, ctx, stk, lw, pd, resume = queue.pop()
                if pc in R["visited"] and not resume: continue
                uc.context_restore(ctx); uc.mem_write(WLO, stk)
                lastw.clear(); lastw.update(lw); pending.clear(); pending.update(pd)
                st["n"] = 0; st["stale"] = 0; st["susp"] = False; R["runs"] += 1
                try: uc.emu_start(pc, hi, count=MAXRUN + 10)
                except UcError as e: R["err"].append("%x:%s" % (pc, e))
        finally:
            w.cb = None; w.mr = None; w.mw = None
        if not queue or R["insns"] >= MAXTOT:
            self.done = True
            R["unvisited"] = len(bst - R["visited"]); R["nblocks"] = len(bst)
            R["timeout"] = bool(queue)
        return self.done

def explore(f, loops, tlimit=3.0):
    e = Explorer(f, loops)
    e.run(time.time() + tlimit)
    if not e.done:
        e.R["unvisited"] = len(e.bst - e.R["visited"]); e.R["nblocks"] = len(e.bst); e.R["timeout"] = True
    return e.R

# ---------------- encoding ----------------
def enc_movimm(rd, v, is64, signed_from=None):
    """value v as it would be produced by the load (already extended)."""
    mask = (1 << 64) - 1 if is64 else 0xffffffff
    v &= mask
    if v <= 0xffff: return (0xD2800000 if is64 else 0x52800000) | (v << 5) | rd
    nv = (~v) & mask
    if nv <= 0xffff: return (0x92800000 if is64 else 0x12800000) | (nv << 5) | rd
    return None
def enc_b(a, t): return deflat.enc_b(a, t)

LOADS = {"LDRB": (1, False), "LDURB": (1, False), "LDRSB": (1, True), "LDURSB": (1, True),
         "LDRH": (2, False), "LDURH": (2, False), "LDRSH": (2, True), "LDURSH": (2, True)}

def load_info(ea):
    m = mn(ea)
    if m not in LOADS: return None
    d = idc.GetDisasm(ea).split(";")[0]
    if "!" in d or idc.get_operand_type(ea, 2) != 0: return None   # writeback / post-index
    o0 = idc.print_operand(ea, 0); o1 = idc.print_operand(ea, 1)
    if not o0 or o0[0] not in "WX" or o0 in ("WZR", "XZR"): return None
    size, sgn = LOADS[m]
    return dict(size=size, sgn=sgn, is64=o0[0] == "X", rd=word(ea) & 0x1f, op1=o1)

def extend(v, size, sgn):
    if sgn and v & (1 << (8 * size - 1)): v -= 1 << (8 * size)
    return v

def static_frame_addr(ea, x29, x19, x19ok):
    """[X29,#imm] / [X19,#imm] immediate addressing -> absolute address (None otherwise)."""
    ins = ida_ua.insn_t(); ida_ua.decode_insn(ins, ea)
    op = ins.ops[1]
    if op.type not in (ida_ua.o_displ, ida_ua.o_phrase): return None
    o1 = idc.print_operand(ea, 1)
    if "," in o1 and not o1.split(",")[1].strip().startswith("#") and op.type == ida_ua.o_phrase: return None
    base = op.reg  # IDA reg number; compare by text instead
    t = o1.strip("[]").split(",")[0].strip()
    off = op.addr if op.type == ida_ua.o_displ else 0
    if off & (1 << 63): off -= 1 << 64
    if t == "X29" and x29 is not None: return x29 + off
    if t == "X19" and x19ok and x19 is not None: return x19 + off
    return None

LIVEWHY = []
def live_after(start, regs, f, depth=0, seen=None, budget=None):
    """True if any of regs (ints; 'F' = flags) may be read starting at start before being overwritten."""
    if budget is None: budget = [600]
    if seen is None: seen = set()
    if start in seen: return False
    seen.add(start)
    regs = set(regs); ea = start
    def why(s):
        LIVEWHY.append("%x %s %s" % (ea, s, sorted(map(str, regs)))); return True
    while True:
        if not (f.start_ea <= ea < f.end_ea): return why("leave")
        budget[0] -= 1
        if budget[0] < 0: return why("budget")
        w = word(ea); m = mn(ea)
        try: r, wv, mem, wb = rw(ea)
        except Fail: return why("dec")
        if m == "BR": return why("br")
        if m == "RET":
            return why("ret") if (regs & {0, 1}) else False
        if is_bl(w) or is_blr(w):
            if r & regs: return why("blr")
            argn = callee_nargs(ea)
            if set(range(argn)) & regs: return why("arg")
            regs -= set(range(19)); regs.discard("F")
            if not regs: return False
            ea += 4; continue
        if "F" in regs and (m in FLAGUSE or m.startswith("B.")): return why("flag")
        if r & regs: return why("read")
        regs -= wv
        if m in FLAGSET: regs.discard("F")
        if not regs: return False
        if deflat.is_b(w):
            return live_after(idc.get_operand_value(ea, 0), regs, f, depth + 1, seen, budget)
        if is_condbr(w):
            if live_after(condbr_target(ea, w), regs, f, depth + 1, seen, budget): return True
            return live_after(ea + 4, regs, f, depth + 1, seen, budget)
        ea += isz(ea)

def callee_nargs(ea):
    """number of integer argument registers the callee may read (8 if unknown). Only trusts prototypes of
    imported functions (stubs); Darwin arm64 passes variadic args on the stack."""
    import ida_typeinf, ida_nalt
    w = word(ea)
    if not is_bl(w): return 8
    t = idc.get_operand_value(ea, 0)
    sn = idc.get_segm_name(t) or ""
    if "stub" not in sn and "plt" not in sn and "UNDEF" not in sn:
        return internal_nargs(t)
    tif = ida_typeinf.tinfo_t()
    if not ida_nalt.get_tinfo(tif, t): return 8
    fi = ida_typeinf.func_type_data_t()
    if not tif.get_func_details(fi): return 8
    n = 0
    for a in fi:
        sz = a.type.get_size()
        if a.type.is_floating() : continue
        n += 2 if sz == 16 else 1
    return min(8, n)

_NA = {}
def internal_nargs(t, depth=0):
    """highest arg reg (X0-X7) an internal function may read before writing, +1 (8 if unknown)."""
    if t in _NA: return _NA[t]
    g = ida_funcs.get_func(t)
    if g is None or g.start_ea != t or depth > 2: return 8
    _NA[t] = 8   # recursion guard
    used = set(); seen = {}   # ea -> set of still-unwritten regs seen
    todo = [(t, frozenset(range(8)))]; budget = 3000; ok = True
    while todo:
        ea, un = todo.pop()
        if not un: continue
        if ea in seen and un <= seen[ea]: continue
        seen[ea] = seen.get(ea, frozenset()) | un
        budget -= 1
        if budget < 0 or not (g.start_ea <= ea < g.end_ea): ok = False; break
        try: r, wv, mem, wb = rw(ea)
        except Fail: ok = False; break
        w = word(ea)
        if mn(ea) == "BR": ok = False; break
        used |= (r & un)
        un = un - wv
        if is_bl(w) or is_blr(w):
            if is_blr(w): ok = False; break
            n = callee_nargs_at(idc.get_operand_value(ea, 0), depth + 1)
            used |= (set(range(n)) & un)
            un = frozenset()
        todo.extend((s_, frozenset(un)) for s_ in succs_of(ea, g))
    _NA[t] = (max(used) + 1 if used else 0) if ok else 8
    return _NA[t]

def callee_nargs_at(t, depth):
    sn = idc.get_segm_name(t) or ""
    if "stub" in sn: 
        class E: pass
        return 8
    return internal_nargs(t, depth)

def succs_of(ea, f):
    w = word(ea); m = mn(ea)
    if m in ("RET", "BR") or w == 0 or (w & 0xFFE0001F) == 0xD4200000: return []
    if deflat.is_b(w): return [idc.get_operand_value(ea, 0)]
    if is_condbr(w): return [condbr_target(ea, w), ea + 4]
    return [ea + isz(ea)]

def reg_escapes(h, r, f, okpcs, budget=4000):
    seen = set(); todo = succs_of(h, f)
    while todo:
        ea = todo.pop()
        if ea in seen: continue
        if not (f.start_ea <= ea < f.end_ea): return "leave@%x" % ea
        seen.add(ea); budget -= 1
        if budget < 0: return "budget"
        try: rr, ww, _, _ = rw(ea)
        except Fail: return "dec@%x" % ea
        w = word(ea)
        if mn(ea) == "BR": return "br@%x" % ea
        if r in rr and ea not in okpcs: return "%x" % ea
        if r in ww: continue
        if (is_bl(w) or is_blr(w)) and r < 19: continue
        todo.extend(succs_of(ea, f))
    return None

# ---------------- per function ----------------
def reachable(f):
    fc = ida_gdl.FlowChart(f, flags=ida_gdl.FC_PREDS)
    bl = {b.start_ea: b for b in fc if b.start_ea < b.end_ea}
    seen = set(); todo = [f.start_ea]
    while todo:
        x = todo.pop()
        if x in seen or x not in bl: continue
        seen.add(x)
        todo.extend(s.start_ea for s in bl[x].succs())
    return seen, bl

def fold_function(fea, apply=False, tlimit=3.0, R=None, loops=None):
    f = ida_funcs.get_func(fea)
    if loops is None: loops = find_loops(f)
    res = dict(f=fea, loops=len(loops), folded=0, killed=0, patches=[], notes=[])
    if not loops: return res
    if R is None: R = explore(f, loops, tlimit)
    reach, bl = reachable(f)
    unvis = reach - R["visited"]
    full = not unvis
    res.update(cov="%d/%d" % (len(reach & R["visited"]), len(reach)), runs=R["runs"], insns=R["insns"], timeout=R["timeout"])
    looppcs = set(); strb2t = {}; byt = {}
    for L in loops: looppcs |= L["body"]; strb2t[L["strb"]] = L["t"]; byt[L["t"]] = L
    heads = list(idautils.Heads(f.start_ea, f.end_ea))
    mns = {h: mn(h) for h in heads}
    # per-loop outputs
    lc = {}; lrange = {}
    for t, base, data in R["tables"]:
        lrange.setdefault(t, set()).add((base, len(data)))
        for i, bb in enumerate(data): lc.setdefault((t, base + i), set()).add(bb)
    def lval(t, a):
        v = lc.get((t, a)); return next(iter(v)) if v and len(v) == 1 else None
    # region-level constants (every observed writer is a loop and all agree)
    tv = {}
    for (t, a), v in lc.items(): tv.setdefault(a, set()).update(v)
    nonloop_w = set()
    for pc, ws in R["writes"].items():
        if pc in strb2t: continue
        for addr, size in ws:
            if addr == "many": nonloop_w |= set(tv); break
            for i in range(size): nonloop_w.add(addr + i)
    x29 = next(iter(R["x29"])) if len(R["x29"]) == 1 else None
    x19 = next(iter(R["x19"])) if len(R["x19"]) == 1 else None
    x19ok = True
    for h in heads:
        if h > f.start_ea + 0x40 and mns[h] not in ("STP", "STR", "STUR", "CMP", "CMN", "TST") and idc.print_operand(h, 0) in ("X19", "W19"):
            x19ok = False; break
    sfa = {}
    for h in heads:
        m = mns[h]
        if (m.startswith("ST") or m.startswith("LD")) and h not in looppcs:
            a = static_frame_addr(h, x29, x19, x19ok)
            if a is not None: sfa[h] = a
    for h, a in sfa.items():
        m = mns[h]
        if m.startswith("ST"):
            sz = {"STRB": 1, "STURB": 1, "STRH": 2, "STURH": 2}.get(m, 8 if idc.print_operand(h, 0).startswith("X") else 4)
            if m == "STP": sz *= 2
            for i in range(sz): nonloop_w.add(a + i)
    regconst = {a: next(iter(v)) for a, v in tv.items() if len(v) == 1 and a not in nonloop_w}
    exits = {}
    for L in loops: exits.setdefault(L["exit"], []).append(L["t"])
    def after_loop(h):
        """loop t whose exit flows straight (no store/branch/call) to h, or None."""
        b = h
        while b >= f.start_ea:
            if b in exits: return exits[b]
            pb = idc.prev_head(b, 0); pm = mns.get(pb, "")
            if not pm or pm.startswith("B") or pm.startswith("ST") or pm in ("RET", "CBZ", "CBNZ", "TBZ", "TBNZ", "SVC"): return None
            b = pb
        return None
    patches = []; folded = {}
    for h in heads:
        if h in looppcs or mns[h] not in LOADS: continue
        li = load_info(h)
        if not li: continue
        obs = R["reads"].get(h); addr = None; how = None; v = None
        if obs and ("many",) in obs: continue
        if obs:
            addrs = set((o[0], o[1]) for o in obs)
            if len(addrs) != 1: continue
            addr, size = next(iter(addrs))
            if size != li["size"]: continue
            vals = set(o[2] for o in obs)
            if len(vals) != 1: continue
            ov = next(iter(vals))
            if h in sfa and sfa[h] != addr: res["notes"].append("addrmismatch@%x" % h); continue
        elif h in sfa: addr = sfa[h]
        else: continue
        n = li["size"]
        # rule (i): directly after a decode loop covering the bytes
        al = after_loop(h) if h in sfa else None
        if al:
            for t in al:
                vs = [lval(t, addr + i) for i in range(n)]
                rg = lrange.get(t)
                if None not in vs and rg and len(rg) == 1:
                    v = sum(x << (8 * i) for i, x in enumerate(vs)); how = "after_loop"; break
        if v is None and obs:
            provs = set(o[3] for o in obs)
            ok = all(p is not None and p in strb2t for pr in provs for p in pr)
            if ok:
                # rule (iii): region constant
                if all(addr + i in regconst for i in range(n)):
                    v = sum(regconst[addr + i] << (8 * i) for i in range(n)); how = "region"
                # rule (ii): single provenance loop + full coverage
                elif full and len(set(strb2t[p] for pr in provs for p in pr)) == 1:
                    t = strb2t[next(iter(provs))[0]]
                    vs = [lval(t, addr + i) for i in range(n)]
                    if None not in vs: v = sum(x << (8 * i) for i, x in enumerate(vs)); how = "prov"
        if v is None: continue
        if h not in sfa and not full and how != "after_loop":
            res["notes"].append("ptrfold_uncovered@%x" % h); continue
        if obs and ov != v: res["notes"].append("mismatch@%x" % h); continue
        ev = extend(v, n, li["sgn"])
        nw = enc_movimm(li["rd"], ev, li["is64"])
        if nw is None: continue
        patches.append((h, word(h), nw, "fold", "%s=%d %s%s" % (li["op1"], ev, how, "" if obs else " static")))
        folded[h] = addr
    res["folded"] = len(patches)
    # ---- kill decode loops whose output is no longer read ----
    unvis_ld = False; unvis_call = False
    for x in unvis:
        for h in idautils.Heads(x, bl[x].end_ea):
            m = mns.get(h, "")
            if m.startswith("LD") and h not in sfa: unvis_ld = True
            if m in ("BL", "BLR"): unvis_call = True
    readprov = {}   # loop t -> set of reader pcs (unfolded)
    for pc, ps in R["prov"].items():
        if pc in folded: continue
        for p in ps:
            if p in strb2t: readprov.setdefault(strb2t[p], set()).add(pc)
    mats = []
    for h in heads:
        m = mns[h]
        if h not in looppcs and m in ("SUB", "ADD") and idc.print_operand(h, 1) in ("X29", "X19") and idc.get_operand_type(h, 2) == idc.o_imm:
            bv = x29 if idc.print_operand(h, 1) == "X29" else x19
            vv = idc.get_operand_value(h, 2)
            mats.append((h, None if bv is None else ((bv - vv) if m == "SUB" else (bv + vv))))
    esc_cache = {}
    unf_by_addr = {}
    for h, a in sfa.items():
        if mns[h].startswith("LD") and h not in folded:
            for i in range(8): unf_by_addr.setdefault(a + i, []).append((h, a))
    cand = {}; needed = set(); readers = {}
    unexec = [L["t"] for L in loops if L["t"] not in lrange]
    if unexec and not full:
        res["notes"].append("unexec_uncovered %d" % len(unexec)); needed = set(byt)
    for L in loops:
        t = L["t"]; rg = lrange.get(t)
        if t in needed: continue
        if not rg or len(rg) != 1:
            if rg: needed.add(t); res["notes"].append("multirange@%x" % t)
            continue
        base, n = next(iter(rg))
        rd = readprov.get(t, set()) - {t}
        readers[t] = set(x for x in rd if x in byt)
        nl = [x for x in rd if x not in byt]
        if nl: res["notes"].append("read@%x by %s" % (t, ",".join("%x" % x for x in sorted(nl)[:3]))); needed.add(t); continue
        bad = None
        cs = set()
        for a_ in range(base, base + n): cs.update(unf_by_addr.get(a_, ()))
        for h, a in sorted(cs):
            al = after_loop(h)
            if al and t not in al and any(lrange.get(t2) and all(base2 <= a < base2 + n2 for base2, n2 in lrange[t2]) for t2 in al): continue
            if h in R["reads"] and full: continue
            bad = h; break
        if bad: res["notes"].append("sread@%x by %x" % (t, bad)); needed.add(t); continue
        if any(base <= cv <= base + n for cv in R["callargs"]): res["notes"].append("callarg@%x" % t); needed.add(t); continue
        if unvis_ld or unvis_call:
            esc = False
            for h, a in mats:
                if a is None or not (base <= a <= base + n): continue
                r = regno(idc.print_operand(h, 0))
                if (h, r) not in esc_cache: esc_cache[(h, r)] = reg_escapes(h, r, f, looppcs)
                if esc_cache[(h, r)]: esc = True; break
            if esc: res["notes"].append("escape_uncovered@%x" % t); needed.add(t); continue
        if live_after(L["exit"], {L["idx"], L["tr"], "F"}, f):
            er = R.get("exitregs", {}).get(t, set())
            mat = None
            if len(er) == 1:
                xi, xt, nz = next(iter(er))
                w1 = enc_movimm(L["idx"], xi, True); w2 = enc_movimm(L["tr"], xt & 0xffffffff, False)
                if xt >> 32: w2 = None
                b1 = L["mov"]; t0 = L["t"]
                if w1 is not None and w2 is not None and nz == 0b0110 and xi == n and \
                        idc.next_head(b1, f.end_ea) + 8 == t0 and t0 - b1 == 12:
                    i_ = L["idx"]
                    w3 = 0xEB00001F | (i_ << 16) | (i_ << 5)    # CMP Xi, Xi  -> Z=1 C=1 N=0 V=0
                    mat = [(b1, word(b1), w1), (b1 + 4, word(b1 + 4), w2), (b1 + 8, word(b1 + 8), w3),
                           (t0, word(t0), enc_b(t0, L["exit"]))]
            if mat is None:
                res["notes"].append("live@%x" % t); needed.add(t); continue
            cand[t] = (L, mat); continue
        cand[t] = (L, None)
    changed = True
    while changed:
        changed = False
        for t, rs in readers.items():
            if t not in needed and rs & needed:
                needed.add(t); changed = True
    for t, (L, mat) in sorted(cand.items()):
        if t in needed: res["notes"].append("needed@%x" % t); continue
        if mat is None:
            patches.append((L["beq"], word(L["beq"]), enc_b(L["beq"], L["exit"]), "kill", "decode loop %x dead" % t))
        else:
            for a_, o_, n_ in mat: patches.append((a_, o_, n_, "killmat", "decode loop %x replaced by its exit state" % t))
            res["killmat"] = res.get("killmat", 0) + 1
        res["killed"] += 1
    res["patches"] = [("%x" % a, "%08x" % o, "%08x" % n_, k, c) for a, o, n_, k, c in patches]
    if apply: apply_patches(fea, patches)
    return res

def apply_patches(fea, patches):
    logp = A + "/patches.json"
    log = json.load(open(logp)) if os.path.exists(logp) else []
    for a, o, n, k, c in patches:
        if word(a) != o: continue
        ida_bytes.patch_dword(a, n)
        log.append(dict(ea="%x" % a, old="%08x" % o, new="%08x" % n, kind=k, func="%x" % fea, note=c))
        if k == "kill": idc.set_cmt(a, "decode loop removed (table folded)", 0)
    open(logp, "w").write(json.dumps(log))
    ida_funcs.reanalyze_function(ida_funcs.get_func(fea))


# ---------------- resumable driver (module globals persist between idascript calls) ----------------
DRV = {}
def driver_init(funcs, tag, apply):
    DRV.clear()
    DRV.update(todo=list(funcs), i=0, cur=None, tag=tag, apply=apply, t_start=time.time())
    p = "%s/fold_%s.json" % (A, tag)
    DRV["res"] = json.load(open(p)) if os.path.exists(p) else {}

TL = []
def tl(x): TL.append("%.2f %s" % (time.time() - TL0[0], x))
TL0 = [0]
def driver_step(budget=3.3):
    dl = time.time() + budget
    TL.clear(); TL0[0] = time.time()
    res = DRV["res"]
    while time.time() < dl:
        cur = DRV["cur"]
        if cur is None:
            if DRV["i"] >= len(DRV["todo"]): break
            fea = DRV["todo"][DRV["i"]]; DRV["i"] += 1
            if "%x" % fea in res: continue
            f = ida_funcs.get_func(fea)
            if f is None: continue
            loops = find_loops(f)
            if not loops: res["%x" % fea] = dict(loops=0); continue
            DRV["cur"] = cur = dict(fea=fea, loops=loops, ex=Explorer(f, loops), calls=0, phase="explore")
        cur["calls"] += 1
        ex = cur["ex"]; tl("%x %s" % (cur["fea"], cur["phase"]))
        if cur["phase"] == "explore":
            ex.run(dl - 1.2 if cur["calls"] < 15 else dl)
            if not ex.done and cur["calls"] >= 15:
                ex.done = True; ex.R["timeout"] = True
            if not ex.done: break
            cur["phase"] = "analyze"
        if cur["phase"] == "analyze":
            need = 0.4 + 0.012 * len(cur["loops"])
            if dl - time.time() < need and time.time() > dl - budget + 0.3: break
            DRV["last"] = cur
            try:
                r = fold_function(cur["fea"], apply=False, R=ex.R, loops=cur["loops"])
            except Exception as e:
                import traceback
                res["%x" % cur["fea"]] = dict(exc=traceback.format_exc().splitlines()[-1]); DRV["cur"] = None; continue
            cur["patches"] = [(int(a_, 16), int(o, 16), int(n_, 16), k, c) for a_, o, n_, k, c in r.pop("patches")]
            cur["res"] = r; cur["phase"] = "apply" if DRV["apply"] else "done"; cur["pi"] = 0
            tl("analyzed")
        if cur["phase"] == "apply":
            logp = A + "/patches.json"
            log = json.load(open(logp)) if os.path.exists(logp) else []
            ps = cur["patches"]
            while cur["pi"] < len(ps) and time.time() < dl - 0.3:
                a_, o, n_, k, c = ps[cur["pi"]]; cur["pi"] += 1
                if word(a_) != o: continue
                ida_bytes.patch_dword(a_, n_)
                log.append(dict(ea="%x" % a_, old="%08x" % o, new="%08x" % n_, kind=k, func="%x" % cur["fea"], note=c))
                if k == "kill": idc.set_cmt(a_, "decode loop removed (table folded)", 0)
                if k == "killmat" and (n_ >> 26) == 5: idc.set_cmt(a_, "decode loop removed; exit regs/flags materialized above", 0)
            open(logp, "w").write(json.dumps(log))
            if cur["pi"] < len(ps): break
            cur["phase"] = "done"; tl("applied %d" % len(ps))
            ida_funcs.reanalyze_function(ida_funcs.get_func(cur["fea"]))
        if cur["phase"] == "done":
            res["%x" % cur["fea"]] = cur["res"]; DRV["cur"] = None
    tl("loopend")
    json.dump(res, open("%s/fold_%s.json" % (A, DRV["tag"]), "w"))
    tl("dumped")
    open(A + "/tl.txt", "w").write("\n".join(TL))
    left = len(DRV["todo"]) - DRV["i"] + (1 if DRV["cur"] else 0)
    open("%s/drv_%s.txt" % (A, DRV["tag"]), "w").write("done %d left %d cur %s\n" % (len(res), left, ("%x %s" % (DRV["cur"]["fea"], DRV["cur"]["phase"])) if DRV["cur"] else "-"))
    return left
