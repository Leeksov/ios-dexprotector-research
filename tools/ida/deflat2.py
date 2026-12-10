import os, sys
try: _TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
except NameError: _TOOLS = os.environ["DP_TOOLS"]   # when exec()'d inside IDA, set DP_TOOLS=<repo>/tools
sys.path.insert(0, _TOOLS); sys.path.insert(0, os.path.join(_TOOLS, "ida"))
import dpenv
# deflat2: extends ../deflat.py to recover leftover CFF edges.
#  * trampolines in dead code (decode-loop bodies killed by fold.py, unreachable NOP runs) for `nospace`
#  * per-edge materialization of dispatcher-provided registers for `target_reads_disp`
#  * unreachable (no-xref) connector blocks are ignored (`nopred`)
#  * state values loaded from a frame slot that holds a constant at that point (`datadep_LDR*`) via emulation
import sys, json, os
P = dpenv.WORK
A = dpenv.WORK
if P not in sys.path: sys.path.insert(0, P)
import idc, idautils, ida_funcs, ida_bytes, ida_xref
import deflat
from deflat import (Fail, mn, word, isz, rw, regno, items, term_info, seq_of, reach_values, run_from, enc_b,
                    enc_bcond, relocate, is_csel, csel_cond, PURE, FLAGSET, FLAGUSE, REGS)
from unicorn.arm64_const import UC_ARM64_REG_NZCV

NOP = 0xD503201F

# ---------------- run_from capturing per-edge entry registers ----------------
_orig_cb_target = None
def run_edge(fn, src, force=None, regs=None, stack=None, redirect=None):
    """deflat.run_from + per-register last writer along the path (src .. target)."""
    from unicorn import UcError
    from unicorn.arm64_const import UC_ARM64_REG_X0, UC_ARM64_REG_PC
    w = deflat.world(); uc = w.uc
    uc.context_restore(fn.ctx)
    if regs:
        for r, v in regs.items():
            if r < 29: uc.reg_write(REGS[r], v)
    uc.mem_write(deflat.STACK, stack or fn.stack)
    st = {"passed": False, "target": None, "n": 0, "err": None, "lastw": {}}
    hb = fn.hb; ds = fn.ds; bst = fn.bstarts; lo = fn.f.start_ea; hi = fn.f.end_ea
    def cb(uc, a):
        st["n"] += 1
        if st["n"] > deflat.MAXI: st["err"] = "maxinsn"; uc.emu_stop(); return
        if a == hb: st["passed"] = True
        elif st["passed"] and a in bst and a not in ds:
            st["target"] = a; uc.emu_stop(); return
        if not (lo <= a < hi): st["err"] = "leftfunc@%x" % a; uc.emu_stop(); return
        wd = word(a)
        if redirect and a in redirect:
            uc.reg_write(UC_ARM64_REG_PC, redirect[a]); return
        if force and a in force:
            c = csel_cond(wd) if is_csel(wd) else (wd & 0xF)
            uc.reg_write(UC_ARM64_REG_NZCV, deflat.nzcv_for(c, force[a]))
        try: wr = rw(a)[1]
        except Fail: wr = set(range(31))
        if deflat.is_bl(wd) or deflat.is_blr(wd) or deflat.is_svc(wd):
            wr = set(range(19))
        for r in wr: st["lastw"][r] = a
        if deflat.is_bl(wd) or deflat.is_blr(wd) or deflat.is_svc(wd):
            uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, a + 4); return
        if wd == 0 or (wd & 0xFFE0001F) == 0xD4200000 or (wd & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
            st["err"] = "trap@%x" % a; uc.emu_stop(); return
    w.cb = cb
    try: uc.emu_start(src, hi, count=deflat.MAXI + 10)
    except UcError as e: st["err"] = st["err"] or ("uc:%s" % e)
    w.cb = None
    if st["target"] is not None:
        st["regs"] = {i: uc.reg_read(REGS[i]) for i in range(29)}
        st["nzcv"] = uc.reg_read(UC_ARM64_REG_NZCV) >> 28
    return st

def mat_regs(fn, rr, need, removed):
    """registers among need whose value at target entry was produced inside the bypassed code (dispatcher
    blocks or removed/bypassed instructions) -> must be materialized; others flow through unchanged."""
    out = []
    for r in sorted(need):
        a = rr["lastw"].get(r)
        if a is None: continue
        inds = any(fn.bl[d].start_ea <= a < fn.bl[d].end_ea for d in fn.ds)
        if inds or a in removed: out.append(r)
    return out

# ---------------- dead space allocator ----------------
_PATCHLOG = None
def patchlog():
    global _PATCHLOG
    if _PATCHLOG is None:
        p = A + "/patches.json"
        _PATCHLOG = json.load(open(p)) if os.path.exists(p) else []
    return _PATCHLOG

def has_inbound(ea, lo, hi):
    """any code/data xref to ea from outside [lo,hi)?"""
    for x in idautils.XrefsTo(ea, 0):
        if x.type == ida_xref.fl_F: continue
        if not (lo <= x.frm < hi): return True
    return False

def dead_ranges(f):
    """list of [start, end) dead, reusable code ranges inside f."""
    out = []
    fe = "%x" % f.start_ea
    for e in patchlog():
        if e.get("func") != fe: continue
        a = int(e["ea"], 16); new = int(e["new"], 16)
        if e["kind"] == "kill":
            t = a + 4                      # loop body t..h (B.LT at h)
            h = deflat_loop_end(t, f)
            if h: out.append((t, h + 4))
        elif e["kind"] == "killmat" and (new >> 26) == 5:
            t = a; h = deflat_loop_end(t, f, killmat=True)
            if h: out.append((t + 4, h + 4))
    # unreachable NOP runs (after an unconditional branch / ret)
    ea = f.start_ea
    while ea < f.end_ea:
        if word(ea) == NOP and ea > f.start_ea:
            pw = word(ea - 4)
            if deflat.is_b(pw) or (pw & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
                s = ea
                while ea < f.end_ea and word(ea) == NOP: ea += 4
                if ea - s >= 8: out.append((s, ea))
                continue
        ea += 4
    # validate: nothing jumps into the range from outside; drop words we already used (cff patches)
    used = set(int(e["ea"], 16) for e in patchlog() if e.get("kind") == "cff" and e.get("func") == fe)
    good = []
    for s, e in out:
        if any(has_inbound(x, s, e) for x in range(s, e, 4)): continue
        cur = None
        for x in range(s, e, 4):
            if x in used:
                if cur: good.append(cur); cur = None
                continue
            if cur is None: cur = [x, x + 4]
            else: cur[1] = x + 4
        if cur: good.append(cur)
    return [g for g in good if g[1] - g[0] >= 8]

def deflat_loop_end(t, f, killmat=False):
    """address of the B.LT closing the decode loop whose first insn is t (t holds LDRB or, for killmat, B)."""
    ea = t
    for _ in range(24):
        ea += 4
        if ea >= f.end_ea: return None
        w = word(ea)
        if (w & 0xFF00001F) == 0x5400000B:   # B.LT
            off = (w >> 5) & 0x7ffff
            if off & (1 << 18): off -= 1 << 19
            if ea + off * 4 == t: return ea
    return None

class Alloc:
    def __init__(self, f):
        self.free = dead_ranges(f)
        self.used = []
    def take(self, nwords, near):
        best = None
        for r in self.free:
            if (r[1] - r[0]) // 4 >= nwords:
                d = abs(r[0] - near)
                if d < (1 << 19) * 4 - 0x1000 and (best is None or d < best[0]): best = (d, r)
        if best is None: return None
        r = best[1]; a = r[0]; r[0] += 4 * nwords
        self.used.append((a, nwords))
        return a

# ---------------- encoding ----------------
def mat_words(reg, v):
    """MOVZ/MOVN/MOVK sequence putting 64-bit v into Xreg."""
    v &= (1 << 64) - 1
    hw = [(v >> (16 * i)) & 0xffff for i in range(4)]
    if v < (1 << 32):
        nz = [i for i in range(2) if hw[i]] or [0]
        ws = [0x52800000 | (nz[0] << 21) | (hw[nz[0]] << 5) | reg]
        for i in nz[1:]: ws.append(0x72800000 | (i << 21) | (hw[i] << 5) | reg)
        return ws
    nf = [i for i in range(4) if hw[i] != 0xffff]
    nzs = [i for i in range(4) if hw[i]]
    if len(nf) < len(nzs):
        i0 = nf[0] if nf else 0
        ws = [0x92800000 | (i0 << 21) | ((~hw[i0] & 0xffff) << 5) | reg]
        for i in nf[1:]: ws.append(0xF2800000 | (i << 21) | (hw[i] << 5) | reg)
        return ws
    ws = [0xD2800000 | (nzs[0] << 21) | (hw[nzs[0]] << 5) | reg]
    for i in nzs[1:]: ws.append(0xF2800000 | (i << 21) | (hw[i] << 5) | reg)
    return ws

def emit_kept(kept, pos):
    words = []
    for ea in kept:
        m = mn(ea)
        if m == "LDR" and not idc.print_operand(ea, 1).startswith("["): raise Fail("ldrlit")
        if m in ("CBZ", "CBNZ", "TBZ", "TBNZ", "B", "BR", "RET") or m.startswith("B."): raise Fail("branch_in_kept")
        for j in range(isz(ea) // 4):
            words.append(relocate(word(ea + 4 * j), ea + 4 * j, pos)); pos += 4
    return words, pos

# ---------------- safety: what a target needs from the dispatcher ----------------
def target_needs(fn, t):
    """(regs, flags) block t reads before writing that the dispatcher may have set."""
    written = set(); need = set(); flags = False; fset = False
    for ea in items(t, fn.bl[t].end_ea):
        r, wv, mem, wb = rw(ea)
        m = mn(ea)
        if ea not in fn.slice_eas:
            need |= (r - written) & fn.dclob
            if not fset and (m in FLAGUSE or m.startswith("B.")): flags = True
        written |= wv
        if m in FLAGSET: fset = True
    return need, flags

SZ = {"LDR": None, "LDUR": None, "LDRB": 1, "LDURB": 1, "LDRH": 2, "LDURH": 2,
      "STR": None, "STUR": None, "STRB": 1, "STURB": 1, "STRH": 2, "STURH": 2}
def state_reg_of(fn, ea, r):
    """register of a wide store that lands on the state slot."""
    if mn(ea) not in ("STP", "STNP"): return set(r) - {29, 31}
    hb_, hoff, hsz = slot_of(fn.hload, fn)
    o = idc.print_operand(ea, 2)
    b = o.strip("[]!").split(",")[0].strip()
    off = idc.get_operand_value(ea, 2)
    if off & (1 << 63): off -= 1 << 64
    sz = 8 if idc.print_operand(ea, 0).startswith("X") else 4
    if hb_ is None or b != hb_: return set(r) - {29, 31}
    if off == hoff: return {regno(idc.print_operand(ea, 0))} - {31}
    if off + sz == hoff: return {regno(idc.print_operand(ea, 1))} - {31}
    return set(r) - {29, 31}

def sp_invariant(fn):
    v = fn.__dict__.get("_spinv")
    if v is None:
        v = True
        for s_, b in fn.bl.items():
            ii = items(b.start_ea, b.end_ea)
            if s_ in fn.prolog or any(mn(x) == "RET" for x in ii): continue
            for x in ii:
                if idc.print_operand(x, 0) in ("SP", "WSP"): v = False; break
                if mn(x) in ("STP", "LDP", "STR", "LDR") and idc.print_operand(x, 1 if mn(x) in ("STR", "LDR") else 2).endswith("!") and "SP" in idc.print_operand(x, 1 if mn(x) in ("STR", "LDR") else 2): v = False; break
            if not v: break
        fn._spinv = v
    return v

def slot_of(ea, fn=None):
    m = mn(ea)
    o = idc.print_operand(ea, 1)
    if not o.startswith("[") or not o.endswith("]") or idc.get_operand_type(ea, 2) != 0: return None, None, None
    b = o[1:-1].split(",")[0].strip()
    if b not in ("X29", "X19") and not (b == "SP" and fn is not None and sp_invariant(fn)): return None, None, None
    if "," in o and not o.split(",")[1].strip().startswith("#"): return None, None, None
    off = idc.get_operand_value(ea, 1)
    if off & (1 << 63): off -= 1 << 64
    if off >= 1 << 31: off -= 1 << 32
    size = SZ.get(m, 0)
    if size is None: size = 8 if idc.print_operand(ea, 0).startswith("X") else 4
    if not size: return None, None, None
    return b, off, size

def const_slot(fn, base, off, size):
    """value if every store to [base,#off] in the function stores the same constant and nothing else touches it."""
    if base == "X19" and 19 not in fn.invariant: return None
    f = fn.f; vals = set()
    for h in idautils.Heads(f.start_ea, f.end_ea):
        m = mn(h)
        if m in ("SUB", "ADD") and idc.print_operand(h, 1) == base and idc.get_operand_type(h, 2) == idc.o_imm:
            v = idc.get_operand_value(h, 2); a = -v if m == "SUB" else v
            if a <= off < a + 64 and idc.print_operand(h, 0) not in ("SP", "X29"): return None   # address taken
        if not m.startswith("ST"): continue
        o = idc.print_operand(h, 1)
        if base not in o and "SP" not in o: continue
        b2, o2, s2 = slot_of(h, fn)
        if b2 is None:
            if m in ("STP", "STNP") and base in o: 
                bb = o.strip("[]!").split(",")[0]
                if bb == base:
                    o3 = idc.get_operand_value(h, 2)
                    if o3 & (1 << 63): o3 -= 1 << 64
                    if o3 - 16 < off < o3 + 32: return None
            continue
        if b2 != base: continue
        if o2 + s2 <= off or off + size <= o2: continue
        if (o2, s2) != (off, size): return None
        src = idc.print_operand(h, 0)
        if src in ("WZR", "XZR"): vals.add(0); continue
        r = regno(src); v = None
        g = h
        for _ in range(12):
            g = idc.prev_head(g, f.start_ea)
            if g == idc.BADADDR or g < f.start_ea: break
            try: wv = rw(g)[1]
            except Fail: break
            if r in wv:
                if mn(g) in ("MOV", "MOVZ", "MOVN") and idc.get_operand_type(g, 1) == idc.o_imm:
                    v = idc.get_operand_value(g, 1) & 0xffffffffffffffff
                break
            if mn(g).startswith("B") or mn(g) == "RET" or g in fn.bstarts: break
        if v is None: return None
        vals.add(v & ((1 << (8 * size)) - 1))
    return vals.pop() if len(vals) == 1 else None

# ---------------- plan with trampolines / materialization ----------------
def plan2(fn, src, chain, alloc):
    blocks = [src] + chain
    seq = seq_of(fn, blocks)
    n = len(seq)
    cls = [None] * n
    needS = set(); needK = set(); cs = []; memdep = []
    for i in range(n - 1, -1, -1):
        ea, k, isterm = seq[i]
        r, wv, mem, wb = rw(ea)
        m = mn(ea)
        if isterm: cls[i] = "S"; continue
        if ea in fn.slotw:
            ssz = 4 if idc.print_operand(fn.hload, 0).startswith("W") else 8
            wide = m in ("STP", "STNP") or (idc.print_operand(ea, 0).startswith("X") and ssz == 4)
            if wide:   # store also writes a real variable next to the state slot: keep it
                cls[i] = "K"; needK |= r; needS |= state_reg_of(fn, ea, r); continue
            cls[i] = "S"; needS |= r; continue
        if wv & needS:
            if m not in PURE or mem:
                # state value loaded from memory: accept if emulation shows it is constant for this edge
                if m in ("LDR", "LDUR", "LDURB", "LDRB", "LDRH", "LDURH") and not wb:
                    memdep.append(i)
                    if wv & needK:
                        cls[i] = "K"; needK -= wv; needK |= r
                    else:
                        cls[i] = "S"
                    needS -= wv; needS |= (r - {29, 31}); continue
                raise Fail("datadep_%s@%x" % (m, ea))
            if is_csel(word(ea)): cs.append(i)
            if wv & needK:
                cls[i] = "K"; needK -= wv; needK |= r
            else:
                cls[i] = "S"
            needS -= wv; needS |= r
            continue
        cls[i] = "K"; needK -= wv; needK |= r
    ov = reach_values(fn, src, needS)
    if ov is None: raise Fail("datadep_entry %s" % sorted(needS))
    if len(cs) > 1: raise Fail("multi_csel")
    flagsplit = False
    if cs:
        ci = cs[0]
        for i in range(ci + 1, n):
            if cls[i] == "K" and mn(seq[i][0]) in FLAGSET: flagsplit = True
    stack = None
    if memdep:
        stack = bytearray(fn.stack)
        for i in memdep:
            ea = seq[i][0]
            base, off, size = slot_of(ea, fn)
            if base is None: raise Fail("datadep_ptr@%x" % ea)
            v = const_slot(fn, base, off, size)
            if v is None: raise Fail("datadep_slot@%x" % ea)
            uc = deflat.world().uc
            uc.context_restore(fn.ctx)
            from unicorn.arm64_const import UC_ARM64_REG_X29, UC_ARM64_REG_X19, UC_ARM64_REG_SP
            bv = uc.reg_read({"X29": UC_ARM64_REG_X29, "X19": UC_ARM64_REG_X19, "SP": UC_ARM64_REG_SP}[base])
            o = bv + off - deflat.STACK
            if not (0 <= o < len(stack) - size): raise Fail("datadep_range@%x" % ea)
            stack[o:o + size] = (v & ((1 << (8 * size)) - 1)).to_bytes(size, "little")
        stack = bytes(stack)
    if cs:
        c = seq[cs[0]][0]
        rt = run_edge(fn, src, force={c: True}, regs=ov, stack=stack); rf = run_edge(fn, src, force={c: False}, regs=ov, stack=stack)
        if rt["target"] is None or rf["target"] is None: raise Fail("emu:%s/%s" % (rt["err"], rf["err"]))
        runs = [(rt, csel_cond(word(c))), (rf, None)]
    else:
        r0 = run_edge(fn, src, regs=ov, stack=stack)
        if r0["target"] is None: raise Fail("emu:%s" % r0["err"])
        runs = [(r0, None)]
    src_idx = [i for i in range(n) if seq[i][1] == 0]
    s_in_src = [i for i in src_idx if cls[i] == "S"]
    if not s_in_src: raise Fail("noslot")
    i0 = s_in_src[0]
    region_start = seq[i0][0]; region_end = fn.bl[src].end_ea
    avail = (region_end - region_start) // 4
    kept = [seq[i][0] for i in range(i0, n) if cls[i] == "K"]
    sl = set(seq[i][0] for i in range(n) if cls[i] == "S")
    tt = runs[0][0]["target"]; tf = runs[-1][0]["target"]
    split = None
    if flagsplit:
        # branch at the CSEL point; kept code after it is duplicated on both paths
        ci = cs[0]
        if ci < i0: raise Fail("flags_after_csel_pre")
        split = sum(1 for i in range(i0, ci) if cls[i] == "K")
    return dict(region=(region_start, avail), kept=kept, runs=runs, sl=sl, tt=tt, tf=tf, src=src, split=split)

def materialize(fn, pl, alloc, need_of):
    """turn a plan into patch words, using trampolines when needed."""
    region_start, avail = pl["region"]
    kept = pl["kept"]; runs = pl["runs"]
    # per edge: target + mov words for needed regs
    edges = []
    for rr, cond in runs:
        t = rr["target"]
        need, flags = need_of(t)
        mw = []
        for r in mat_regs(fn, rr, need, pl["sl"] | pl.get("bypass", set())):
            mw += mat_words(r, rr["regs"][r])
        if flags: raise Fail("target_reads_flags@%x" % t)
        edges.append((t, mw, cond))
    two = len(edges) == 2 and (edges[0][0] != edges[1][0] or edges[0][1] != edges[1][1])
    if not two: edges = edges[:1]
    # layout A: everything inline
    split = pl.get("split")
    def build(pos0, with_tramp):
        words = []; pos = pos0
        if split is not None and len(edges) == 2:
            (t1, m1, cond), (t2, m2, _) = edges
            kw, pos = emit_kept(kept[:split], pos); words += kw
            tail = kept[split:]
            ntail = sum(isz(e) // 4 for e in tail)
            l1 = pos + 4 * (1 + ntail + len(m2) + 1)
            words.append(enc_bcond(pos, l1, cond)); pos += 4
            kw, pos = emit_kept(tail, pos); words += kw
            for w in m2: words.append(w); pos += 4
            words.append(enc_b(pos, t2)); pos += 4
            kw, pos = emit_kept(tail, pos); words += kw
            for w in m1: words.append(w); pos += 4
            words.append(enc_b(pos, t1)); pos += 4
            return words
        kw, pos = emit_kept(kept, pos); words += kw
        extra = []
        if len(edges) == 1:
            t, mw, _ = edges[0]
            for w in mw: words.append(w); pos += 4
            words.append(enc_b(pos, t)); pos += 4
        else:
            (t1, m1, cond), (t2, m2, _) = edges
            if not m1:
                words.append(enc_bcond(pos, t1, cond)); pos += 4
                for w in m2: words.append(w); pos += 4
                words.append(enc_b(pos, t2)); pos += 4
            else:
                # B.cond L1 ; m2 ; B t2 ; L1: m1 ; B t1
                l1 = pos + 4 * (1 + len(m2) + 1)
                words.append(enc_bcond(pos, l1, cond)); pos += 4
                for w in m2: words.append(w); pos += 4
                words.append(enc_b(pos, t2)); pos += 4
                for w in m1: words.append(w); pos += 4
                words.append(enc_b(pos, t1)); pos += 4
        return words
    words = build(region_start, False)
    if len(words) <= avail:
        out = words + [NOP] * (avail - len(words))
        return [(region_start + 4 * i, w) for i, w in enumerate(out)], False
    # layout B: trampoline holds everything; region gets a single B
    if avail < 1: raise Fail("nospace_region0")
    need_n = len(build(0, True)) if False else len(words)
    ta = alloc.take(need_n, region_start)
    if ta is None: raise Fail("nospace %d>%d notramp" % (len(words), avail))
    tw = build(ta, True)
    out = [enc_b(region_start, ta)] + [NOP] * (avail - 1)
    return [(region_start + 4 * i, w) for i, w in enumerate(out)] + [(ta + 4 * i, w) for i, w in enumerate(tw)], True

def is_cbtb(w): return (w & 0x7E000000) in (0x34000000, 0x36000000)
def cbtb_target(a, w):
    if (w & 0x7E000000) == 0x34000000:
        o = (w >> 5) & 0x7ffff; o = o - (1 << 19) if o & (1 << 18) else o
    else:
        o = (w >> 5) & 0x3fff; o = o - (1 << 14) if o & (1 << 13) else o
    return a + 4 * o
def cbtb_retarget(w, a, t):
    d = (t - a) >> 2
    if (w & 0x7E000000) == 0x34000000:
        if not (-(1 << 18) <= d < (1 << 18)): raise Fail("range")
        return (w & ~(0x7ffff << 5)) | ((d & 0x7ffff) << 5)
    if not (-(1 << 13) <= d < (1 << 13)): raise Fail("range")
    return (w & ~(0x3fff << 5)) | ((d & 0x3fff) << 5)

def plan_cond(fn, x, chain, alloc, need_of):
    """source block x ends in a conditional branch (B.cond/CBZ/CBNZ/TBZ/TBNZ) whose one side leads (via
    state-only connectors) to the dispatcher head."""
    ii = items(x, fn.bl[x].end_ea); last = ii[-1]; w = word(last)
    bc = deflat.is_bcond(w); cb = is_cbtb(w)
    if not (bc or cb): raise Fail("cond_notbranch")
    nxt = chain[0] if chain else fn.hb
    bt = idc.get_operand_value(last, 0) if bc else cbtb_target(last, w)
    if bt == nxt: d = True
    elif fn.bl[x].end_ea == nxt: d = False
    else: raise Fail("cond_shape")
    for ea in ii[:-1]:
        if mn(ea) in FLAGUSE: raise Fail("cond_flaguse")
    for b in [x] + chain:
        r = run_from(fn, b, record_slot=True)
        fn.slotw |= set(a for a in r["slotw"] if fn.bl[b].start_ea <= a < fn.bl[b].end_ea)
    wchain = set()
    for b in chain:
        ii2 = items(b, fn.bl[b].end_ea)
        for ea in ii2:
            m = mn(ea)
            r_, wv, mem, wb = rw(ea)
            if ea == ii2[-1] and m == "B": continue
            if mem and ea not in fn.slotw: raise Fail("cond_chain_mem@%x" % ea)
            if m in FLAGSET: raise Fail("cond_chain_flags@%x" % ea)
            wchain |= wv
    if wchain - fn.dclob: raise Fail("cond_chain_writes %s" % sorted(wchain - fn.dclob))
    need = deflat.slice_need(fn, [x] + chain)
    if need is None: raise Fail("cond_noslot")
    ov = reach_values(fn, x, need)
    if ov is None: raise Fail("cond_datadep %s" % sorted(need))
    if bc: rr = run_edge(fn, x, force={last: d}, regs=ov)
    else: rr = run_edge(fn, x, regs=ov, redirect={last: bt if d else last + 4})
    t = rr["target"]
    if t is None: raise Fail("cond_emu:%s" % rr["err"])
    nd, flags = need_of(t)
    if flags: raise Fail("target_reads_flags@%x" % t)
    rneed = set(nd)
    written = set()
    for ea in items(t, fn.bl[t].end_ea):
        r_, wv, mem, wb = rw(ea)
        rneed |= (r_ - written) & wchain
        written |= wv
    bypass = set()
    for b in chain: bypass |= set(items(b, fn.bl[b].end_ea))
    mw = []
    for rg in mat_regs(fn, rr, rneed, bypass): mw += mat_words(rg, rr["regs"][rg])
    cond = w & 0xF
    def br_to(at, tgt, orig_w):
        return enc_bcond(at, tgt, cond) if bc else cbtb_retarget(orig_w, at, tgt)
    if d:
        if not mw:
            try: return [(last, br_to(last, t, w))], False
            except Fail: pass
        ta = alloc.take(len(mw) + 1, last)
        if ta is None: raise Fail("cond_notramp")
        tw = mw + [enc_b(ta + 4 * len(mw), t)]
        return [(last, br_to(last, ta, w))] + [(ta + 4 * i, v) for i, v in enumerate(tw)], True
    else:
        ta = alloc.take(len(mw) + 2, last)
        if ta is None: raise Fail("cond_notramp")
        tw = [br_to(ta, bt, w)] + mw + [enc_b(ta + 4 * (1 + len(mw)), t)]
        return [(last, enc_b(last, ta))] + [(ta + 4 * i, v) for i, v in enumerate(tw)], True

def reachable_blocks(fn):
    """blocks reachable from entry, or None if the function has an unresolved indirect branch."""
    import ida_nalt
    for b in fn.bl.values():
        for ea in items(b.start_ea, b.end_ea):
            if mn(ea) == "BR" and ida_nalt.get_switch_info(ea) is None: return None
    seen = set(); todo = [fn.f.start_ea]
    while todo:
        x = todo.pop()
        if x in seen or x not in fn.bl: continue
        seen.add(x); todo.extend(s.start_ea for s in fn.bl[x].succs())
    return seen

def unreachable_block(fn, b):
    if b == fn.f.start_ea: return False
    if any(True for _ in fn.bl[b].preds()): return False
    for x in idautils.XrefsTo(b, 0):
        return False
    return True

def deflatten_one2(fea, skip_hbs=(), apply=False, log=None):
    fn = deflat.analyze(fea, skip_hbs)
    fn.dclob = set()
    for d in fn.ds:
        for ea in items(d, fn.bl[d].end_ea):
            fn.dclob |= rw(ea)[1]
    fn.slice_eas = set()
    alloc = Alloc(fn.f)
    plans = {}; lastfails = []
    for _pass in range(3):
        fn._rvc = {}
        srcs, fails = deflat.collect_sources(fn)
        progress = False
        for src, chain in srcs:
            if src in plans: continue
            try:
                pl = plan2(fn, src, chain, alloc)
                plans[src] = pl; fn.slice_eas |= pl["sl"]; progress = True
            except Fail as e:
                fails.append((src, str(e)))
        lastfails = fails
        if not fails or not progress: break
    # drop failures on blocks unreachable from the function entry (dead decode-loop bodies, orphaned connectors)
    reach = reachable_blocks(fn)
    fails = []; ignored = 0
    for s, why in lastfails:
        if reach is not None and s not in reach: ignored += 1; continue
        if why.startswith("nopred") or why.startswith("deep"):
            if unreachable_block(fn, s): ignored += 1; continue
        fails.append((s, why))
    needc = {}
    def need_of(t):
        if t not in needc: needc[t] = target_needs(fn, t)
        return needc[t]
    patches = []; ntramp = 0; nmat = 0; ncond = 0
    rest = []
    for s_, why in fails:
        if why.startswith("edge_cond->"):
            ch = [int(c, 16) for c in why[len("edge_cond->"):].split(",") if c]
            try:
                ps, tr = plan_cond(fn, s_, ch, alloc, need_of)
                patches += ps; ntramp += tr; ncond += 1; continue
            except Fail as e:
                rest.append((s_, str(e))); continue
        rest.append((s_, why))
    fails = rest
    for src, pl in plans.items():
        try:
            ps, tr = materialize(fn, pl, alloc, need_of)
            patches += ps; ntramp += tr
            if any(need_of(t)[0] for t in (pl["tt"], pl["tf"])): nmat += 1
        except Fail as e:
            fails.append((src, str(e)))
    # head: jump to init target (materialize if needed)
    full = not fails
    if full:
        t = fn.init_target
        need, flags = need_of(t)
        if flags: full = False; fails.append((fn.hb, "init_flags"))
        elif need:
            uc = deflat.world().uc
            r = run_edge(fn, fn.hb)   # from the head with the snapshot context
            if r["target"] != t: full = False; fails.append((fn.hb, "init_emu"))
            else:
                mw = []
                for rg in mat_regs(fn, r, need, set()): mw += mat_words(rg, r["regs"][rg])
                ta = alloc.take(len(mw) + 1, fn.hb)
                if ta is None: full = False; fails.append((fn.hb, "init_notramp"))
                else:
                    patches += [(ta + 4 * i, w) for i, w in enumerate(mw)] + [(ta + 4 * len(mw), enc_b(ta + 4 * len(mw), t))]
                    patches.append((fn.hb, enc_b(fn.hb, ta)))
        else:
            patches.append((fn.hb, enc_b(fn.hb, t)))
    # sanity: no patch overlaps another
    seen = set()
    for ea, w in patches:
        if ea in seen: raise Fail("overlap@%x" % ea)
        seen.add(ea)
    if apply:
        L = patchlog()
        todo = [dict(ea="%x" % ea, old="%08x" % word(ea), new="%08x" % w, kind="cff", func="%x" % fea, note="hb %x" % fn.hb)
                for ea, w in patches if word(ea) != w]
        open(A + "/pending_cff.json", "w").write(json.dumps(todo))
        for e in todo:
            ida_bytes.patch_dword(int(e["ea"], 16), int(e["new"], 16))
            L.append(e)
        for a, nw in alloc.used:
            idc.set_cmt(a, "CFF trampoline", 0)
        open(A + "/patches.json", "w").write(json.dumps(L))
        os.remove(A + "/pending_cff.json")
        if hasattr(deflat, "rw_clear"): deflat.rw_clear()
    return {"f": fea, "hb": fn.hb, "srcs": len(plans) + len(lastfails), "ok": len(plans) - sum(1 for s, w in fails if s in plans),
            "fails": fails, "full": full, "nwords": len(patches), "tramp": ntramp, "mat": nmat, "ignored": ignored, "cond": ncond, "relax": locals().get("nrelax", 0)}

DEPTH = 3
def collect_sources_gen(fn):
    """deflat.collect_sources, yielding after every dispatcher predecessor (for chunked execution)."""
    res = []; fails = []
    def slotw_of(bs):
        r = run_from(fn, bs, record_slot=True)
        b = fn.bl[bs]
        return set(x for x in r["slotw"] if b.start_ea <= x < b.end_ea)
    def walk(x, chain, depth):
        b = fn.bl[x]
        ii, kind, tgt = term_info(fn, b)
        nxt = chain[0] if chain else fn.hb
        if kind not in ("b", "ft") or tgt != nxt:
            fails.append((x, "edge_%s->%s" % (kind, ",".join("%x" % c for c in chain)))); return
        sw = slotw_of(x); fn.slotw |= sw
        need = deflat.slice_need(fn, [x] + chain)
        if need is not None and reach_values(fn, x, need) is not None:
            res.append((x, chain)); return
        if depth >= DEPTH: fails.append((x, "deep")); return
        preds = [p.start_ea for p in b.preds()]
        if not preds: fails.append((x, "nopred")); return
        for p in preds:
            if p in fn.prolog or p in fn.ds:
                fails.append((x, "conn_from_%s need=%s chain=%s" % ("prolog" if p in fn.prolog else "disp", sorted(need) if need is not None else None, ",".join("%x" % c for c in chain)))); continue
            walk(p, [x] + chain, depth + 1)
    for p in list(fn.bl[fn.hb].preds()):
        s_ = p.start_ea
        if s_ in fn.ds or s_ in fn.prolog or s_ == fn.f.start_ea: continue
        walk(s_, [], 0)
        yield
    return res, fails

def deflatten_one2_gen(fea, skip_hbs=(), apply=False, log=None):
    yield
    fn = deflat.analyze(fea, skip_hbs)
    fn.dclob = set()
    for d in fn.ds:
        for ea in items(d, fn.bl[d].end_ea):
            fn.dclob |= rw(ea)[1]
    fn.slice_eas = set()
    alloc = Alloc(fn.f)
    plans = {}; lastfails = []
    for _pass in range(3):
        fn._rvc = {}
        srcs, fails = yield from collect_sources_gen(fn)
        progress = False
        for src, chain in srcs:
            yield
            if src in plans: continue
            try:
                pl = plan2(fn, src, chain, alloc)
                plans[src] = pl; fn.slice_eas |= pl["sl"]; progress = True
            except Fail as e:
                fails.append((src, str(e)))
        lastfails = fails
        if not fails or not progress: break
    # drop failures on blocks unreachable from the function entry (dead decode-loop bodies, orphaned connectors)
    reach = reachable_blocks(fn)
    fails = []; ignored = 0
    for s, why in lastfails:
        if reach is not None and s not in reach: ignored += 1; continue
        if why.startswith("nopred") or why.startswith("deep"):
            if unreachable_block(fn, s): ignored += 1; continue
        fails.append((s, why))
    needc = {}
    def need_of(t):
        if t not in needc: needc[t] = target_needs(fn, t)
        return needc[t]
    patches = []; ntramp = 0; nmat = 0; ncond = 0
    rest = []
    for s_, why in fails:
        yield
        if why.startswith("edge_cond->"):
            ch = [int(c, 16) for c in why[len("edge_cond->"):].split(",") if c]
            try:
                ps, tr = plan_cond(fn, s_, ch, alloc, need_of)
                patches += ps; ntramp += tr; ncond += 1; continue
            except Fail as e:
                rest.append((s_, str(e))); continue
        rest.append((s_, why))
    fails = rest
    for src, pl in plans.items():
        yield
        try:
            ps, tr = materialize(fn, pl, alloc, need_of)
            patches += ps; ntramp += tr
            if any(need_of(t)[0] for t in (pl["tt"], pl["tf"])): nmat += 1
        except Fail as e:
            fails.append((src, str(e)))
    nrelax = 0
    ds_ranges = []
    if RELAX and fails and RELAX_DS:
        # dispatcher blocks are dead once every edge is redirected: usable only if the result is full
        for d in fn.ds:
            blk = fn.bl[d]
            if any(p.start_ea not in fn.ds and p.start_ea != fn.hb for p in blk.preds()): continue
            if any(has_inbound(x_, blk.start_ea, blk.end_ea) and not all(
                    (fr.frm in fn.ds or any(fn.bl[q].start_ea <= fr.frm < fn.bl[q].end_ea for q in fn.ds) or
                     fn.bl[fn.hb].start_ea <= fr.frm < fn.bl[fn.hb].end_ea)
                    for fr in idautils.XrefsTo(x_, 0) if fr.type != ida_xref.fl_F)
                    for x_ in range(blk.start_ea, blk.end_ea, 4)): continue
            s0 = blk.start_ea + (4 if d == fn.hb else 0)
            if blk.end_ea - s0 >= 8: ds_ranges.append([s0, blk.end_ea])
        alloc.free += [list(r) for r in ds_ranges]
    if RELAX and fails:
        reach_r = reachable_blocks(fn)
        rest = []
        for s_, why in fails:
            yield
            try:
                ps, tr = relax_fix(fn, s_, alloc, need_of, reach_r)
                patches += ps; ntramp += tr; nrelax += 1
            except Fail as e:
                rest.append((s_, why + " | " + str(e)))
        fails = rest
    # head: jump to init target (materialize if needed)
    full = not fails
    if full:
        t = fn.init_target
        need, flags = need_of(t)
        if flags: full = False; fails.append((fn.hb, "init_flags"))
        elif need:
            uc = deflat.world().uc
            r = run_edge(fn, fn.hb)   # from the head with the snapshot context
            if r["target"] != t: full = False; fails.append((fn.hb, "init_emu"))
            else:
                mw = []
                for rg in mat_regs(fn, r, need, set()): mw += mat_words(rg, r["regs"][rg])
                ta = alloc.take(len(mw) + 1, fn.hb)
                if ta is None: full = False; fails.append((fn.hb, "init_notramp"))
                else:
                    patches += [(ta + 4 * i, w) for i, w in enumerate(mw)] + [(ta + 4 * len(mw), enc_b(ta + 4 * len(mw), t))]
                    patches.append((fn.hb, enc_b(fn.hb, ta)))
        else:
            patches.append((fn.hb, enc_b(fn.hb, t)))
    if ds_ranges and not full:
        dsw = set(x_ for r_ in ds_ranges for x_ in range(r_[0], r_[1], 4))
        if any(ea in dsw for ea, w in patches): raise Fail("ds_space_used_but_not_full")
    # sanity: no patch overlaps another
    seen = set()
    for ea, w in patches:
        if ea in seen: raise Fail("overlap@%x" % ea)
        seen.add(ea)
    yield
    if apply:
        L = patchlog()
        todo = [dict(ea="%x" % ea, old="%08x" % word(ea), new="%08x" % w, kind="cff", func="%x" % fea, note="hb %x" % fn.hb)
                for ea, w in patches if word(ea) != w]
        open(A + "/pending_cff.json", "w").write(json.dumps(todo))
        for e in todo:
            ida_bytes.patch_dword(int(e["ea"], 16), int(e["new"], 16))
            L.append(e)
        for a, nw in alloc.used:
            idc.set_cmt(a, "CFF trampoline", 0)
        open(A + "/patches.json", "w").write(json.dumps(L))
        os.remove(A + "/pending_cff.json")
        if hasattr(deflat, "rw_clear"): deflat.rw_clear()
    return {"f": fea, "hb": fn.hb, "srcs": len(plans) + len(lastfails), "ok": len(plans) - sum(1 for s, w in fails if s in plans),
            "fails": fails, "full": full, "nwords": len(patches), "tramp": ntramp, "mat": nmat, "ignored": ignored, "cond": ncond, "relax": locals().get("nrelax", 0)}

def deflatten2(fea, apply=False, max_heads=4):
    out = []; skip = []
    for _ in range(max_heads):
        try:
            r = deflatten_one2(fea, skip, apply)
        except Fail as e:
            if not out: out.append({"f": fea, "err": str(e)})
            break
        out.append(r); skip.append(r["hb"])
        if apply: ida_funcs.reanalyze_function(ida_funcs.get_func(fea))
        if not r["full"]: break
    return out

# ---------------- resumable batch ----------------
import time, traceback
def reconcile_pending():
    """a timeout hit while patching: revert the partially applied patch set (log stays consistent)."""
    pp = A + "/pending_cff.json"
    if not os.path.exists(pp): return 0
    todo = json.load(open(pp)); L = patchlog(); n = 0
    logged = set((e["ea"], e["new"]) for e in L if e.get("kind") == "cff")
    for e in todo:
        a = int(e["ea"], 16)
        if word(a) == int(e["new"], 16):
            ida_bytes.patch_dword(a, int(e["old"], 16)); n += 1
    L[:] = [e for e in L if not (e.get("kind") == "cff" and any(e["ea"] == t["ea"] and e["new"] == t["new"] for t in todo))]
    open(A + "/patches.json", "w").write(json.dumps(L))
    os.remove(pp)
    if todo: ida_funcs.reanalyze_function(ida_funcs.get_func(int(todo[0]["ea"], 16)))
    return n

def run_batch(tag, funcs, apply=False, budget=3.0):
    reconcile_pending()
    p = "%s/d2_%s.json" % (A, tag)
    st = json.load(open(p)) if os.path.exists(p) else {}
    t0 = time.time(); n = 0
    for f in funcs:
        k = "%x" % f
        if k in st: continue
        if time.time() - t0 > budget: break
        st[k] = [{"f": f, "exc": "timeout_inprogress"}]; open(p, "w").write(json.dumps(st))
        try:
            res = deflatten2(f, apply=apply)
            st[k] = [{kk: (vv if kk != "fails" else [("%x" % a, b) for a, b in vv]) for kk, vv in r.items()} for r in res]
        except TimeoutError:
            st[k] = [{"f": f, "exc": "TimeoutError"}]; open(p, "w").write(json.dumps(st)); raise
        except Exception:
            st[k] = [{"f": f, "exc": traceback.format_exc().splitlines()[-1]}]
        n += 1
        open(p, "w").write(json.dumps(st))
    left = sum(1 for f in funcs if "%x" % f not in st)
    open("%s/d2_%s.txt" % (A, tag), "w").write("processed %d, done %d, left %d\n" % (n, len(st), left))
    return left


# ---------------- chunked driver for very large functions ----------------
JOB = {}
def big_step(fea, apply=True, budget=3.0, tag="big"):
    """advance the chunked deflattening of fea; returns 'done' or 'running'."""
    import time as _t
    dl = _t.time() + budget
    reconcile_pending()
    j = JOB.get(fea)
    if j is None:
        j = JOB[fea] = dict(gen=None, skip=[], results=[], done=False)
    while _t.time() < dl and not j["done"]:
        if j["gen"] is None:
            if len(j["results"]) >= 4: j["done"] = True; break
            j["gen"] = deflatten_one2_gen(fea, tuple(j["skip"]), apply)
        try:
            next(j["gen"])
        except StopIteration as e:
            r = e.value; j["gen"] = None
            j["results"].append({k: (v if k != "fails" else [("%x" % a, b) for a, b in v]) for k, v in r.items()})
            j["skip"].append(r["hb"])
            if apply: ida_funcs.reanalyze_function(ida_funcs.get_func(fea))
            if not r["full"]: j["done"] = True
        except Fail as e:
            j["gen"] = None; j["done"] = True
            if not j["results"]: j["results"].append({"f": fea, "err": str(e)})
    p = "%s/d2_%s.json" % (A, tag)
    st = json.load(open(p)) if os.path.exists(p) else {}
    st["%x" % fea] = j["results"] if j["done"] else j["results"] + [{"running": True}]
    open(p, "w").write(json.dumps(st))
    return "done" if j["done"] else "running"


# ---------------- speedups: memoized rw/mn (cleared after every apply) and fast reach_values ----------------
def install_speedups():
    global rw, mn, reach_values
    if not hasattr(deflat, "_rw_orig"):
        deflat._rw_orig = deflat.rw; deflat._mn_orig = deflat.mn
    RC = {}; MC = {}
    def rw_c(ea):
        v = RC.get(ea)
        if v is None:
            v = deflat._rw_orig(ea); RC[ea] = v
        return (set(v[0]), set(v[1]), v[2], v[3])
    def mn_c(ea):
        v = MC.get(ea)
        if v is None: v = deflat._mn_orig(ea); MC[ea] = v
        return v
    def clear(): RC.clear(); MC.clear()
    deflat.rw = rw_c; deflat.mn = mn_c; deflat.rw_clear = clear
    rw = rw_c; mn = mn_c
    if A not in sys.path: sys.path.insert(0, A)
    import fastrv, importlib; importlib.reload(fastrv)
    deflat.reach_values = fastrv.reach_values; reach_values = fastrv.reach_values
install_speedups()

# ---------------- snapshot with branch exploration (for functions whose default path returns early) ----------------
def snapshot2(fn, max_runs=96):
    from unicorn import UcError
    from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_X29, UC_ARM64_REG_LR, UC_ARM64_REG_X0,
                                     UC_ARM64_REG_PC)
    w = deflat.world(); uc = w.uc
    uc.context_restore(w.base_ctx)
    uc.mem_write(deflat.STACK, b"\0" * deflat.STACK_SZ)
    sp = deflat.STACK + deflat.STACK_SZ - 0x20000
    uc.reg_write(UC_ARM64_REG_SP, sp); uc.reg_write(UC_ARM64_REG_X29, sp); uc.reg_write(UC_ARM64_REG_LR, 0)
    for r in range(6): uc.reg_write(REGS[r], deflat.SCRATCH + 0x100)
    WLO = sp - 0x18000; WHI = sp + 0x1000
    hb = fn.hb; lo = fn.f.start_ea; hi = fn.f.end_ea
    queue = [(lo, uc.context_save(), bytes(uc.mem_read(WLO, WHI - WLO)), frozenset())]
    tried = set(); res = {}
    st = {}
    def cb(uc, a):
        st["n"] += 1
        if st["n"] > 20000: uc.emu_stop(); return
        if not (lo <= a < hi): uc.emu_stop(); return
        if a == hb:
            res["ctx"] = uc.context_save(); res["stack"] = bytes(uc.mem_read(deflat.STACK, deflat.STACK_SZ))
            res["exec"] = set(st["exec"]); return
        if a in fn.bstarts: st["exec"].add(a)
        wd = word(a)
        if is_condbr(wd):
            for t in (condbr_target(a, wd), a + 4):
                if (a, t) not in tried and lo <= t < hi:
                    tried.add((a, t))
                    queue.append((t, uc.context_save(), bytes(uc.mem_read(WLO, WHI - WLO)), frozenset(st["exec"])))
        if deflat.is_bl(wd) or deflat.is_blr(wd) or deflat.is_svc(wd):
            uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, a + 4); return
        if wd == 0 or (wd & 0xFFE0001F) == 0xD4200000 or (wd & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
            uc.emu_stop(); return
    def mr(uc, addr, size):
        if "ctx" in res and "slot" not in res and uc.reg_read(UC_ARM64_REG_PC) == fn.hload:
            res["slot"] = addr; uc.emu_stop()
    w.cb = cb; w.mr = mr
    runs = 0
    try:
        while queue and "slot" not in res and runs < max_runs:
            pc, ctx, stk, ex = queue.pop(0); runs += 1
            uc.context_restore(ctx); uc.mem_write(WLO, stk)
            st["n"] = 0; st["exec"] = set(ex)
            res.pop("ctx", None)
            try: uc.emu_start(pc, hi, count=20010)
            except UcError: pass
    finally:
        w.cb = None; w.mr = None
    if "slot" not in res: raise Fail("snapshot2:noreach runs=%d" % runs)
    fn.ctx, fn.stack, fn.slot, fn.prolog = res["ctx"], res["stack"], res["slot"], res["exec"]
    uc.context_restore(fn.ctx)
    fn.snapregs = {i: uc.reg_read(REGS[i]) for i in range(29)}
    fn.entry_regs = {}
    r = run_from(fn, fn.hb)
    if r["target"] is None: raise Fail("init:%s" % r["err"])
    fn.init_target = r["target"]

def is_condbr(w): return (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) in (0x34000000, 0x36000000)
def condbr_target(a, w):
    if (w & 0xFF000010) == 0x54000000 or (w & 0x7E000000) == 0x34000000:
        o = (w >> 5) & 0x7ffff; o = o - (1 << 19) if o & (1 << 18) else o
    else:
        o = (w >> 5) & 0x3fff; o = o - (1 << 14) if o & (1 << 13) else o
    return a + 4 * o

if not hasattr(deflat, "_snapshot_orig"): deflat._snapshot_orig = deflat.snapshot
def snapshot_any(fn):
    try: deflat._snapshot_orig(fn)
    except Fail as e:
        if "trap" not in str(e) and "maxinsn" not in str(e): raise
        snapshot2(fn)
deflat.snapshot = snapshot_any

# ---------------- stricter dispatcher-head detection: the head block must compare the decoded state ----------------
if not hasattr(deflat, "_head_orig"): deflat._head_orig = deflat.head_candidates
def head_candidates_strict(fn):
    out = []
    for c in deflat._head_orig(fn):
        n, s, ld, sreg = c
        b = fn.bl[s]
        ok = False
        for ea in items(b.start_ea, b.end_ea):
            if mn(ea) == "CMP" and regno(idc.print_operand(ea, 0)) == sreg: ok = True; break
        if ok:
            # a dispatcher head is pure: no stores, no calls in the head block
            if any(mn(ea).startswith("ST") or mn(ea) in ("BL", "BLR", "SVC") for ea in items(b.start_ea, b.end_ea)):
                continue
            fn.hb, fn.sreg = s, sreg
            try: dsz = len(deflat.dispatcher_set(fn))
            except Exception: dsz = 0
            out.append((dsz, n, c))
    out.sort(key=lambda x: (x[0], x[1]), reverse=True)
    # keep deflat's contract: tuple[0] is the inflow score checked against >= 3
    return [(max(c[0], 3) if d >= 3 else 0, c[1], c[2], c[3]) for d, n, c in out]
deflat.head_candidates = head_candidates_strict

def big_list(funcs, apply, tag, budget=2.5):
    import time as _t
    dl = _t.time() + budget
    p = "%s/d2_%s.json" % (A, tag)
    for f in funcs:
        st = json.load(open(p)) if os.path.exists(p) else {}
        v = st.get("%x" % f)
        if v and not (v and isinstance(v[-1], dict) and v[-1].get("running")): continue
        left = dl - _t.time()
        if left < 0.5: return "running"
        r = big_step(f, apply=apply, budget=left, tag=tag)
        if r == "running": return "running"
    return "done"

# ---------------- relaxed edge recovery: keep the source code intact, redirect only its final jump ----------------
RELAX = False
RELAX_DS = False
def path_to_head(fn, x, maxlen=6):
    """[x, c1..ck] following unconditional/fallthrough edges (and for a conditional x, its head-ward side)."""
    P = [x]; cur = x; via = None
    for _ in range(maxlen):
        b = fn.bl[cur]
        ii, kind, tgt = term_info(fn, b)
        if kind == "cond":
            w = word(ii[-1])
            bt = condbr_target(ii[-1], w); ft = b.end_ea
            succ = []
            for s_ in (bt, ft):
                if s_ == fn.hb or s_ in fn.bl and s_ not in fn.ds and leads_to_head(fn, s_, 4): succ.append(s_)
            if len(succ) != 1 or cur != x: raise Fail("relax_cond_shape")
            via = (ii[-1], succ[0] == bt)
            nxt = succ[0]
        elif kind in ("b", "ft"):
            nxt = tgt
        else:
            raise Fail("relax_term_%s" % kind)
        if nxt == fn.hb: return P, via
        if nxt not in fn.bl or nxt in fn.ds: raise Fail("relax_path")
        P.append(nxt); cur = nxt
    raise Fail("relax_long")

def leads_to_head(fn, s_, depth):
    for _ in range(depth):
        if s_ == fn.hb: return True
        b = fn.bl.get(s_)
        if b is None: return False
        ii, kind, tgt = term_info(fn, b)
        if kind not in ("b", "ft"): return False
        s_ = tgt
    return s_ == fn.hb

def relax_fix(fn, x, alloc, need_of, reach):
    import random
    from unicorn.arm64_const import UC_ARM64_REG_PC
    P, via = path_to_head(fn, x)
    # every connector after x must be entered only from the previous path block
    dup = False
    for i in range(1, len(P)):
        ps = [p.start_ea for p in fn.bl[P[i]].preds() if (reach is None or p.start_ea in reach)]
        if ps != [P[i - 1]]: dup = True
    eas = []
    for b in P: eas += items(b, fn.bl[b].end_ea)
    last = eas[-1]; lw = word(last)
    csels = [ea for ea in eas if is_csel(word(ea))]
    if len(csels) > 1: raise Fail("relax_multi_csel")
    if csels:
        ci = eas.index(csels[0])
        for ea in eas[ci + 1:]:
            if mn(ea) in FLAGSET: raise Fail("relax_flags_after_csel")
        if via is not None: raise Fail("relax_csel_and_cond")
    # registers handed over by the dispatcher on entry to x
    regs = None
    xpreds = [p.start_ea for p in fn.bl[x].preds()]
    if xpreds and all(p in fn.ds for p in xpreds):
        regs = dict(fn.entry_regs.get(x) or {})
        if not regs: raise Fail("relax_no_entry_regs")
    blo = [(fn.bl[b].start_ea, fn.bl[b].end_ea) for b in P]
    def inP(a): return any(s <= a < e for s, e in blo)
    def one(force, redirect, perturb):
        w = deflat.world(); uc = w.uc
        reads = []
        def mr(uc_, addr, size):
            if inP(uc_.reg_read(UC_ARM64_REG_PC)): reads.append((addr, size))
        stack = None; saved = []
        rg = dict(regs or {})
        if perturb:
            rnd = random.Random(perturb)
            keep = set(fn.invariant) | {19, 29}
            if "_dsreads" not in fn.__dict__:
                dr = set()
                for d in fn.ds:
                    for ea in items(d, fn.bl[d].end_ea): dr |= rw(ea)[0]
                fn._dsreads = dr
            keep |= fn._dsreads
            for r in range(29):
                if r not in keep and reach_values(fn, x, {r}) is not None: keep.add(r)
            for r in range(29):
                if r in (regs or {}) or r in keep: continue
                rg[r] = rnd.getrandbits(64)
            stack = bytearray(fn.stack)
            for a, sz in perturb_reads:
                if deflat.STACK <= a < deflat.STACK + deflat.STACK_SZ - sz:
                    o = a - deflat.STACK; stack[o:o + sz] = bytes(rnd.getrandbits(8) for _ in range(sz))
                else:
                    try:
                        saved.append((a, bytes(uc.mem_read(a, sz))))
                        uc.mem_write(a, bytes(rnd.getrandbits(8) for _ in range(sz)))
                    except Exception: pass
            stack = bytes(stack)
        w.mr = mr
        try: r = run_edge(fn, x, force=force, regs=rg or None, stack=stack, redirect=redirect)
        finally:
            w.mr = None
            for a, b in saved:
                try: uc.mem_write(a, b)
                except Exception: pass
        return r, reads
    variants = [None]
    if csels: variants = [True, False]
    edges = []
    for v in variants:
        force = {csels[0]: v} if csels else None
        redirect = None
        if via is not None:
            ea_c, taken = via; wc = word(ea_c)
            if deflat.is_bcond(wc): force = {ea_c: taken}
            else: redirect = {ea_c: condbr_target(ea_c, wc) if taken else ea_c + 4}
        r1, reads = one(force, redirect, 0)
        if r1["target"] is None: raise Fail("relax_emu:%s" % r1["err"])
        perturb_reads = reads
        for seed in (1, 2):
            globals()["perturb_reads"] = perturb_reads
            r2, _ = one(force, redirect, seed)
            if r2["target"] != r1["target"]: raise Fail("relax_datadep")
        t = r1["target"]
        need, flags = need_of(t)
        if flags: raise Fail("relax_target_flags")
        mw = []
        for rgn in mat_regs(fn, r1, need, set()):
            mw += mat_words(rgn, r1["regs"][rgn])
        edges.append((t, mw))
    # trampoline
    pre = []
    patch_at = last; patch_kind = "b"
    if dup:
        # connectors are shared with other sources: patch the end of x and copy the connectors into the trampoline
        xe = items(x, fn.bl[x].end_ea); xl = xe[-1]; xw = word(xl)
        if via is not None:
            patch_at = via[0]; patch_kind = "cond" if via[1] else "condft"
        elif deflat.is_b(xw): patch_at = xl
        elif deflat.is_bcond(xw) or is_condbr(xw) or mn(xl) in ("BR", "RET", "BL", "BLR"): raise Fail("relax_dup_exit")
        else: pre = [xl]; patch_at = xl
        for b in P[1:]:
            for ea in items(b, fn.bl[b].end_ea):
                w_ = word(ea)
                if ea == last and deflat.is_b(w_): continue
                if deflat.is_b(w_) and ea == items(b, fn.bl[b].end_ea)[-1]: continue   # B to next path block
                if deflat.is_bcond(w_) or is_condbr(w_) or mn(ea) in ("BR", "RET", "B"): raise Fail("relax_dup_branch@%x" % ea)
                pre.append(ea)
        if patch_kind == "condft": raise Fail("relax_dup_condft")
    elif deflat.is_b(lw) and idc.get_operand_value(last, 0) == fn.hb: pass
    elif deflat.is_b(lw) or deflat.is_bcond(lw) or is_condbr(lw) or mn(last) in ("BR", "RET", "BL", "BLR"):
        raise Fail("relax_exit_kind")
    else:
        pre = [last]
    cond = csel_cond(word(csels[0])) if csels else None
    n = len(pre) + (len(edges[0][1]) + 1 if len(edges) == 1 else 1 + len(edges[1][1]) + 1 + len(edges[0][1]) + 1)
    ta = alloc.take(n, patch_at)
    if ta is None: raise Fail("relax_notramp")
    words = []; pos = ta
    for ea in pre:
        words.append(relocate(word(ea), ea, pos)); pos += 4
    if len(edges) == 1 or (edges[0] == edges[1]):
        t, mw = edges[0]
        for w_ in mw: words.append(w_); pos += 4
        words.append(enc_b(pos, t)); pos += 4
    else:
        (t1, m1), (t2, m2) = edges
        l1 = pos + 4 * (1 + len(m2) + 1)
        words.append(enc_bcond(pos, l1, cond)); pos += 4
        for w_ in m2: words.append(w_); pos += 4
        words.append(enc_b(pos, t2)); pos += 4
        for w_ in m1: words.append(w_); pos += 4
        words.append(enc_b(pos, t1)); pos += 4
    if patch_kind == "cond":
        wc = word(patch_at)
        first = enc_bcond(patch_at, ta, wc & 0xF) if deflat.is_bcond(wc) else cbtb_retarget(wc, patch_at, ta)
    else:
        first = enc_b(patch_at, ta)
    return [(patch_at, first)] + [(ta + 4 * i, w_) for i, w_ in enumerate(words)], True
perturb_reads = []

# ---------------- more dead space ----------------
def compact_preambles(fea, apply=True):
    """killed decode loops: MOV Xi,#0; CMP Xn,#0; B exit  ->  B exit; <dead>; <dead> (X2/W3/flags proven dead)."""
    L = patchlog(); f = ida_funcs.get_func(fea); n = 0
    done = set(int(e["ea"], 16) for e in L if e.get("kind") == "compact")
    for e in list(L):
        if e.get("func") != "%x" % fea or e.get("kind") != "kill": continue
        a = int(e["ea"], 16)
        if a - 8 in done: continue
        w0, w1, w2 = word(a - 8), word(a - 4), word(a)
        if not deflat.is_b(w2) or w2 != int(e["new"], 16): continue
        if (w0 & 0xFFE00000) != 0xD2800000 or ((w0 >> 5) & 0xffff) != 0: continue   # MOVZ Xi,#0
        if (w1 & 0xFF80001F) != 0xF100001F: continue                                 # CMP Xn,#imm
        exit_ = a + 4 * ((w2 & 0x3ffffff) - ((1 << 26) if w2 & (1 << 25) else 0))
        nw = enc_b(a - 8, exit_)
        if apply:
            ida_bytes.patch_dword(a - 8, nw)
            L.append(dict(ea="%x" % (a - 8), old="%08x" % w0, new="%08x" % nw, kind="compact", func="%x" % fea,
                          note="dead decode-loop preamble folded into B (frees 2 words)"))
        n += 1
    if apply and n: open(A + "/patches.json", "w").write(json.dumps(L))
    return n

if "_dead_ranges_orig" not in globals(): _dead_ranges_orig = dead_ranges
def dead_ranges(f):
    base = _dead_ranges_orig(f)
    import ida_nalt
    for x in idautils.Heads(f.start_ea, f.end_ea):
        if idc.print_insn_mnem(x) == "BR" and ida_nalt.get_switch_info(x) is None: return base
    fe = "%x" % f.start_ea
    used = set(int(e["ea"], 16) for e in patchlog() if e.get("kind") == "cff" and e.get("func") == fe)
    extra = []
    ea = f.start_ea
    while ea < f.end_ea:
        w = word(ea)
        if deflat.is_b(w) or (w & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
            s = ea + 4; e = s
            while e < f.end_ea and e - s < 0x200:
                ins = [x for x in idautils.XrefsTo(e, 0) if x.type != ida_xref.fl_F]
                if any(not (s <= x.frm < s + 0x200) for x in ins): break
                e += 4
            # shrink until nothing outside [s,e) jumps in
            while e > s and any(has_inbound(x, s, e) for x in range(s, e, 4)): e -= 4
            if e - s >= 8: extra.append([s, e])
            ea = max(e, ea + 4); continue
        ea += 4
    out = []
    for s, e in base + extra:
        cur = None
        for x in range(s, e, 4):
            if x in used:
                if cur: out.append(cur); cur = None
                continue
            if cur is None: cur = [x, x + 4]
            else: cur[1] = x + 4
        if cur: out.append(cur)
    # merge overlaps
    out.sort(); merged = []
    for s, e in out:
        if merged and s <= merged[-1][1]: merged[-1][1] = max(merged[-1][1], e)
        else: merged.append([s, e])
    return [m for m in merged if m[1] - m[0] >= 8]
