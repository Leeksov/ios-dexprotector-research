# In-IDA CFF deflattener for ios_runtime (OLLVM-style state-variable dispatcher, ARM64).
import re, struct
import idc, idautils, ida_funcs, ida_ua, ida_bytes, ida_gdl, ida_idp
from unicorn import Uc, UcError, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_MEM_UNMAPPED, \
    UC_HOOK_MEM_WRITE, UC_HOOK_MEM_READ, UC_PROT_ALL
from unicorn.arm64_const import *

STACK = 0x7f000000; STACK_SZ = 0x200000
SCRATCH = 0x6000000000
MAXI = 60000

class Fail(Exception): pass

# ---------------- decoding helpers ----------------
def mn(ea): return idc.print_insn_mnem(ea).upper()
def word(ea): return ida_bytes.get_dword(ea)
def isz(ea): return max(4, idc.get_item_size(ea))
REG_RE = re.compile(r'\b([WX])(\d{1,2})\b|\b(SP|WSP)\b')
def regs_in(t):
    out = set()
    for m in REG_RE.finditer(t):
        if m.group(3): out.add(31)
        else: out.add(int(m.group(2)))
    return out
def regno(t):
    s = regs_in(t)
    return next(iter(s)) if len(s) == 1 else None

FLAGSET = {"CMP", "CMN", "TST", "SUBS", "ADDS", "ANDS", "BICS", "NEGS", "ADCS", "SBCS", "CCMP", "CCMN",
           "FCMP", "FCMPE", "MSR"}
FLAGUSE = {"CSEL", "CSINC", "CSINV", "CSNEG", "CSET", "CSETM", "CINC", "CINV", "CNEG", "ADC", "SBC", "ADCS",
           "SBCS", "CCMP", "CCMN", "FCSEL"}
PURE = {"MOV", "MOVK", "MOVZ", "MOVN", "ORR", "CSEL", "ADD", "SUB", "EOR", "AND", "LSL", "LSR", "ASR", "NEG", "MVN"}
FRAME = {29, 31}
PCREL = {"ADR", "ADRP", "B", "BL", "CBZ", "CBNZ", "TBZ", "TBNZ", "BR", "BLR", "RET"}

def rw(ea):
    """(reads, writes, is_mem, writeback) for the item at ea."""
    ins = ida_ua.insn_t()
    if not ida_ua.decode_insn(ins, ea): raise Fail("decode@%x" % ea)
    feat = ins.get_canon_feature()
    reads = set(); writes = set(); mem = False; wb = False
    for i in range(8):
        op = ins.ops[i]
        if op.type == ida_ua.o_void: break
        t = idc.print_operand(ea, i)
        if op.type in (ida_ua.o_phrase, ida_ua.o_displ, ida_ua.o_mem) or t.startswith("["):
            mem = True; reads |= regs_in(t)
            if t.endswith("!") or (i + 1 < 8 and ins.ops[i + 1].type != ida_ua.o_void and t.endswith("]") and mn(ea) in ("LDR", "STR", "LDP", "STP") and "," not in t[1:-1] and idc.print_operand(ea, i + 1).startswith("#")):
                wb = True
            continue
        rs = regs_in(t)
        if ida_idp.has_cf_chg(feat, i): writes |= rs
        if ida_idp.has_cf_use(feat, i): reads |= rs
    m = mn(ea)
    if m in ("MOVK",): reads |= writes
    reads -= FRAME; 
    return reads, writes, mem, wb

# ---------------- condition / encoding helpers ----------------
def cond_holds(c, n, z, cy, v):
    b = c >> 1
    r = [z, cy, n, v, cy and not z, n == v, (n == v) and not z, True][b]
    if (c & 1) and c != 15: r = not r
    return bool(r)
def nzcv_for(c, want):
    for k in range(16):
        if cond_holds(c, (k >> 3) & 1, (k >> 2) & 1, (k >> 1) & 1, k & 1) == want: return k << 28
    return None
def enc_b(a, t):
    off = (t - a) >> 2
    if not (-(1 << 25) <= off < (1 << 25)): raise Fail("range")
    return 0x14000000 | (off & 0x3ffffff)
def enc_bcond(a, t, c):
    off = (t - a) >> 2
    if not (-(1 << 18) <= off < (1 << 18)): raise Fail("range")
    return 0x54000000 | ((off & 0x7ffff) << 5) | c
def is_csel(w): return (w & 0x7FE00C00) == 0x1A800000
def csel_cond(w): return (w >> 12) & 0xF
def is_bl(w): return (w & 0xFC000000) == 0x94000000
def is_blr(w): return (w & 0xFFFFFC1F) == 0xD63F0000
def is_b(w): return (w & 0xFC000000) == 0x14000000
def is_bcond(w): return (w & 0xFF000010) == 0x54000000
def is_svc(w): return (w & 0xFFE0001F) == 0xD4000001
def is_adrp(w): return (w & 0x9F000000) == 0x90000000
def is_adr(w): return (w & 0x9F000000) == 0x10000000

def relocate(w, old, new):
    if old == new: return w
    if is_bl(w) or is_b(w):
        off = w & 0x3ffffff
        if off & (1 << 25): off -= 1 << 26
        t = old + off * 4
        d = (t - new) >> 2
        if not (-(1 << 25) <= d < (1 << 25)): raise Fail("range")
        return (w & 0xFC000000) | (d & 0x3ffffff)
    if is_adrp(w) or is_adr(w):
        imm = ((w >> 5) & 0x7ffff) << 2 | ((w >> 29) & 3)
        if imm & (1 << 20): imm -= 1 << 21
        if is_adrp(w):
            t = (old & ~0xfff) + (imm << 12)
            d = (t - (new & ~0xfff)) >> 12
        else:
            t = old + imm; d = t - new
        if not (-(1 << 20) <= d < (1 << 20)): raise Fail("range")
        d &= 0x1fffff
        return (w & 0x9F00001F) | ((d & 3) << 29) | ((d >> 2) << 5)
    if (w & 0x3B000000) == 0x18000000 or is_bcond(w) or (w & 0x7E000000) in (0x34000000, 0x36000000):
        raise Fail("pcrel_move@%x" % old)   # LDR literal / B.cond / CBZ / TBZ
    return w

# ---------------- unicorn world ----------------
class World:
    def __init__(self):
        self.uc = uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        segs = [(s, idc.get_segm_end(s), idc.get_segm_name(s)) for s in idautils.Segments() if idc.get_segm_name(s) != "UNDEF"]
        lo = min(s for s, e, n in segs) & ~0xfff; hi = (max(e for s, e, n in segs) + 0xfff) & ~0xfff
        uc.mem_map(lo, hi - lo, UC_PROT_ALL)
        for s, e, n in segs:
            if n in ("__bss", "__common"): continue
            b = ida_bytes.get_bytes(s, e - s)
            if b: uc.mem_write(s, b)
        uc.mem_map(STACK, STACK_SZ, UC_PROT_ALL)
        uc.mem_map(SCRATCH, 0x10000, UC_PROT_ALL)
        self.extra = 0
        uc.hook_add(UC_HOOK_MEM_UNMAPPED, self._unmapped)
        uc.hook_add(UC_HOOK_CODE, self._code)
        uc.hook_add(UC_HOOK_MEM_WRITE, self._mw)
        uc.hook_add(UC_HOOK_MEM_READ, self._mr)
        self.base_ctx = uc.context_save()
        self.cb = self.mw = self.mr = None
    def _unmapped(self, uc, acc, addr, size, val, ud):
        if self.extra > 256: return False
        try:
            uc.mem_map(addr & ~0xfff, 0x2000, UC_PROT_ALL); self.extra += 1; return True
        except UcError:
            try:
                uc.mem_map(addr & ~0xfff, 0x1000, UC_PROT_ALL); self.extra += 1; return True
            except UcError: return False
    def _code(self, uc, addr, size, ud):
        if self.cb: self.cb(uc, addr)
    def _mw(self, uc, acc, addr, size, val, ud):
        if self.mw: self.mw(uc, addr, size)
    def _mr(self, uc, acc, addr, size, val, ud):
        if self.mr: self.mr(uc, addr, size)
W = None
def world():
    global W
    if W is None: W = World()
    return W

# ---------------- function model ----------------
class Fn: pass

def items(start, end):
    ea = start; out = []
    while ea < end:
        out.append(ea); ea += isz(ea)
    return out

def build(fea):
    fn = Fn()
    fn.f = ida_funcs.get_func(fea)
    fc = ida_gdl.FlowChart(fn.f, flags=ida_gdl.FC_PREDS)
    fn.bl = {}
    for b in fc:
        if b.start_ea < b.end_ea: fn.bl[b.start_ea] = b
    fn.bstarts = set(fn.bl)
    return fn

def head_candidates(fn):
    c = []
    for s, b in fn.bl.items():
        ii = items(b.start_ea, b.end_ea)
        for k, ea in enumerate(ii[:3]):
            if mn(ea) in ("LDR", "LDUR") and idc.print_operand(ea, 0).startswith("W") and k + 1 < len(ii):
                d = idc.print_operand(ea, 0); n = ii[k + 1]
                if mn(n) in ("EOR", "ADD", "SUB") and idc.print_operand(n, 1) == d:
                    preds = set(p.start_ea for p in b.preds())
                    inflow = set(preds)
                    for p in preds:
                        if p in fn.bl: inflow |= set(q.start_ea for q in fn.bl[p].preds())
                    c.append((len(inflow), s, ea, regno(idc.print_operand(n, 0))))
                    break
    c.sort(reverse=True)
    return c

def dispatcher_set(fn):
    ds = {fn.hb}; todo = [fn.hb]
    allowed = {"CMP", "B", "MOV", "MOVK", "MOVZ", "MOVN", "EOR", "ADD", "SUB", "ORR", "NOP"}
    while todo:
        x = todo.pop()
        for s in fn.bl[x].succs():
            y = s.start_ea
            if y in ds or y not in fn.bl: continue
            ok = True; hascmp = False
            for ea in items(y, fn.bl[y].end_ea):
                m = mn(ea)
                if m.startswith("B."): continue
                if m not in allowed: ok = False; break
                if m == "CMP":
                    if regno(idc.print_operand(ea, 0)) != fn.sreg: ok = False; break
                    hascmp = True
            if ok and hascmp:
                ds.add(y); todo.append(y)
    return ds

REGS = [getattr(__import__("unicorn.arm64_const", fromlist=["x"]), "UC_ARM64_REG_X%d" % i) for i in range(29)]
def run_from(fn, start, force=None, record_slot=False, ctx=None, stack=None, regs=None):
    w = world(); uc = w.uc
    uc.context_restore(ctx or fn.ctx)
    if regs:
        for r, v in regs.items():
            if r < 29: uc.reg_write(REGS[r], v)
    uc.mem_write(STACK, stack or fn.stack)
    st = {"passed": False, "target": None, "n": 0, "err": None, "slotw": set(), "path": []}
    hb = fn.hb; ds = fn.ds; bst = fn.bstarts; lo = fn.f.start_ea; hi = fn.f.end_ea
    def cb(uc, a):
        st["n"] += 1
        if st["n"] > MAXI: st["err"] = "maxinsn"; uc.emu_stop(); return
        if a == hb: st["passed"] = True
        elif st["passed"] and a in bst and a not in ds:
            st["target"] = a
            regs_now = {i: uc.reg_read(REGS[i]) for i in range(29)}
            prev = fn.entry_regs.get(a)
            if prev is None: fn.entry_regs[a] = regs_now
            else: fn.entry_regs[a] = {k: v for k, v in prev.items() if regs_now.get(k) == v}
            uc.emu_stop(); return
        if not st["passed"] and a in bst: st["path"].append(a)
        if not (lo <= a < hi):
            st["err"] = "leftfunc@%x" % a; uc.emu_stop(); return
        wd = word(a)
        if force and a in force:
            c = csel_cond(wd) if is_csel(wd) else (wd & 0xF)
            uc.reg_write(UC_ARM64_REG_NZCV, nzcv_for(c, force[a]))
        if is_bl(wd) or is_blr(wd) or is_svc(wd):
            uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, a + 4); return
        if wd == 0 or (wd & 0xFFE0001F) == 0xD4200000 or (wd & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
            st["err"] = "trap@%x" % a; uc.emu_stop(); return
    def mw(uc, addr, size):
        if addr <= fn.slot < addr + size:
            st["slotw"].add(uc.reg_read(UC_ARM64_REG_PC))
    w.cb = cb; w.mw = mw if record_slot else None
    try: uc.emu_start(start, hi, count=MAXI + 10)
    except UcError as e: st["err"] = st["err"] or ("uc:%s" % e)
    w.cb = None; w.mw = None
    return st

def snapshot(fn):
    w = world(); uc = w.uc
    uc.context_restore(w.base_ctx)
    uc.mem_write(STACK, b"\0" * STACK_SZ)
    sp = STACK + STACK_SZ - 0x20000
    uc.reg_write(UC_ARM64_REG_SP, sp); uc.reg_write(UC_ARM64_REG_X29, sp); uc.reg_write(UC_ARM64_REG_LR, 0)
    for r in (UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5):
        uc.reg_write(r, SCRATCH + 0x100)
    st = {"n": 0, "err": None, "ctx": None, "stack": None, "slot": None, "exec": set()}
    hb = fn.hb; lo = fn.f.start_ea; hi = fn.f.end_ea
    def cb(uc, a):
        st["n"] += 1
        if st["n"] > MAXI: st["err"] = "maxinsn"; uc.emu_stop(); return
        if st["ctx"] is None:
            if a == hb:
                st["ctx"] = uc.context_save(); st["stack"] = bytes(uc.mem_read(STACK, STACK_SZ))
            elif a in fn.bstarts: st["exec"].add(a)
        wd = word(a)
        if is_bl(wd) or is_blr(wd) or is_svc(wd):
            uc.reg_write(UC_ARM64_REG_X0, 0); uc.reg_write(UC_ARM64_REG_PC, a + 4); return
        if wd == 0 or (wd & 0xFFE0001F) == 0xD4200000 or (wd & 0xFFFFFC1F) in (0xD65F0000, 0xD61F0000):
            st["err"] = "trap@%x" % a; uc.emu_stop(); return
    def mr(uc, addr, size):
        if st["slot"] is None and uc.reg_read(UC_ARM64_REG_PC) == fn.hload:
            st["slot"] = addr; uc.emu_stop()
    w.cb = cb; w.mr = mr
    try: uc.emu_start(lo, hi, count=MAXI + 10)
    except UcError as e: st["err"] = st["err"] or ("uc:%s" % e)
    w.cb = None; w.mr = None
    if st["ctx"] is None or st["slot"] is None: raise Fail("snapshot:%s" % st["err"])
    fn.ctx, fn.stack, fn.slot, fn.prolog = st["ctx"], st["stack"], st["slot"], st["exec"]
    uc.context_restore(fn.ctx)
    fn.snapregs = {i: uc.reg_read(REGS[i]) for i in range(29)}
    fn.entry_regs = {}
    r = run_from(fn, fn.hb)
    if r["target"] is None: raise Fail("init:%s" % r["err"])
    fn.init_target = r["target"]

def analyze(fea, skip_hbs=()):
    fn = build(fea)
    cands = [c for c in head_candidates(fn) if c[1] not in skip_hbs]
    if not cands or cands[0][0] < 3: raise Fail("nohead")
    _, fn.hb, fn.hload, fn.sreg = cands[0]
    fn.ds = dispatcher_set(fn)
    snapshot(fn)
    # registers written outside prologue => not invariant
    wr = set()
    for s, b in fn.bl.items():
        if s in fn.prolog or s in fn.ds: continue
        for ea in items(b.start_ea, b.end_ea):
            try: wr |= rw(ea)[1]
            except Fail: pass
    fn.invariant = set(range(32)) - wr
    fn.slotw = set()
    return fn

def only_prolog_defs(fn, x, regs):
    """True if every definition of regs reaching the entry of block x lies in prologue blocks."""
    if not regs: return True
    key = (x, frozenset(regs))
    cache = fn.__dict__.setdefault("_rdc", {})
    if key in cache: return cache[key]
    ok = True
    for r in regs:
        seen = set(); todo = [p.start_ea for p in fn.bl[x].preds()]
        while todo and ok:
            b = todo.pop()
            if b in seen or b not in fn.bl: continue
            seen.add(b)
            hit = False
            for ea in reversed(items(b, fn.bl[b].end_ea)):
                try: wv = rw(ea)[1]
                except Fail: wv = set(range(32))
                if r in wv:
                    hit = True
                    if b not in fn.prolog: ok = False
                    break
            if not hit:
                todo.extend(p.start_ea for p in fn.bl[b].preds())
        if not ok: break
    cache[key] = ok
    return ok

def reach_values(fn, x, regs):
    """dict reg->value if every definition of each reg reaching block x is a prologue def or MOV #imm with one value."""
    out = {}
    cache = fn.__dict__.setdefault("_rvc", {})
    for r in regs:
        key = (x, r)
        if key in cache:
            v = cache[key]
        else:
            vals = set(); bad = False
            seen = set(); todo = [p.start_ea for p in fn.bl[x].preds()]
            while todo and not bad:
                b = todo.pop()
                if b in seen or b not in fn.bl: continue
                seen.add(b); hit = False
                for ea in reversed(items(b, fn.bl[b].end_ea)):
                    try: wv = rw(ea)[1]
                    except Fail: wv = set(range(32))
                    if r in wv:
                        hit = True
                        if b in fn.prolog: vals.add(("snap",))
                        elif mn(ea) in ("MOV", "MOVZ", "MOVN") and idc.get_operand_type(ea, 1) == idc.o_imm:
                            vals.add(idc.get_operand_value(ea, 1) & 0xffffffffffffffff)
                        else: bad = True
                        break
                if not hit: todo.extend(p.start_ea for p in fn.bl[b].preds())
            if ("snap",) in vals:
                vals.discard(("snap",)); vals.add(fn.snapregs.get(r, None))
            if None in vals: bad = True
            if bad or len(vals) != 1: v = None
            else: v = vals.pop()
            cache[key] = v
        if v is None:
            # value supplied by dispatcher on entry to x?
            preds = [p.start_ea for p in fn.bl[x].preds()]
            er = fn.entry_regs.get(x)
            if er is not None and preds and all(p in fn.ds for p in preds) and r in er:
                out[r] = er[r]; fn.__dict__.setdefault("_dispreg", set()).add((x, r)); continue
            return None
        out[r] = v
    return out

def term_info(fn, b):
    """last item, kind, target for block b."""
    ii = items(b.start_ea, b.end_ea); last = ii[-1]; w = word(last); m = mn(last)
    if is_b(w): return ii, "b", idc.get_operand_value(last, 0)
    if is_bcond(w) or m in ("CBZ", "CBNZ", "TBZ", "TBNZ"): return ii, "cond", None
    if m in ("RET", "BR") or (w & 0xFFE0001F) == 0xD4200000 or w == 0: return ii, "stop", None
    return ii, "ft", b.end_ea

def collect_sources(fn):
    """Walk back from HB.  Each result: (source_block, chain_of_connector_blocks)."""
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
        need = slice_need(fn, [x] + chain)
        if need is not None and reach_values(fn, x, need) is not None:
            res.append((x, chain)); return
        if depth >= 3: fails.append((x, "deep")); return
        preds = [p.start_ea for p in b.preds()]
        if not preds: fails.append((x, "nopred")); return
        for p in preds:
            if p in fn.prolog or p in fn.ds:
                fails.append((x, "conn_from_%s need=%s chain=%s" % ("prolog" if p in fn.prolog else "disp", sorted(need) if need is not None else None, ",".join("%x" % c for c in chain)))); continue
            walk(p, [x] + chain, depth + 1)
    for p in fn.bl[fn.hb].preds():
        s = p.start_ea
        if s in fn.ds or s in fn.prolog or s == fn.f.start_ea: continue
        walk(s, [], 0)
    return res, fails

def seq_of(fn, blocks):
    seq = []
    for k, bs in enumerate(blocks):
        b = fn.bl[bs]
        ii, kind, tgt = term_info(fn, b)
        for ea in ii:
            seq.append((ea, k, kind == "b" and ea == ii[-1]))
    return seq

def slice_need(fn, blocks):
    """Backward slice over the concatenated blocks.  Returns needed-regs-at-entry (None if no slot store)."""
    seq = seq_of(fn, blocks)
    needS = set(); found = False
    for ea, k, isterm in reversed(seq):
        if isterm: continue
        r, wv, mem, wb = rw(ea)
        if ea in fn.slotw:
            found = True; needS |= r; continue
        if wv & needS:
            needS -= wv; needS |= r
            if mn(ea) in FLAGUSE: pass
    return needS if found else None

def plan(fn, src, chain):
    blocks = [src] + chain
    seq = seq_of(fn, blocks)
    n = len(seq)
    # classify backwards
    cls = [None] * n
    needS = set(); needK = set()
    cs = []
    for i in range(n - 1, -1, -1):
        ea, k, isterm = seq[i]
        r, wv, mem, wb = rw(ea)
        m = mn(ea)
        if isterm: cls[i] = "S"; continue
        if ea in fn.slotw:
            cls[i] = "S"; needS |= r; continue
        if wv & needS:
            if m not in PURE or mem: raise Fail("datadep_%s@%x" % (m, ea))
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
    # flags: no kept flag-setter after the csel
    if cs:
        ci = cs[0]
        for i in range(ci + 1, n):
            if cls[i] == "K" and mn(seq[i][0]) in FLAGSET: raise Fail("flags_after_csel")
    # targets
    if cs:
        c = seq[cs[0]][0]
        rt = run_from(fn, src, force={c: True}, regs=ov); rf = run_from(fn, src, force={c: False}, regs=ov)
        if rt["target"] is None or rf["target"] is None: raise Fail("emu:%s/%s" % (rt["err"], rf["err"]))
        tt, tf = rt["target"], rf["target"]
        cond = csel_cond(word(c))
    else:
        r0 = run_from(fn, src, regs=ov)
        if r0["target"] is None: raise Fail("emu:%s" % r0["err"])
        tt = tf = r0["target"]; cond = None
    # region inside src: from first S item in src onward
    src_idx = [i for i in range(n) if seq[i][1] == 0]
    s_in_src = [i for i in src_idx if cls[i] == "S"]
    if not s_in_src: raise Fail("noslot")
    i0 = s_in_src[0]
    region_start = seq[i0][0]
    region_end = fn.bl[src].end_ea
    avail = (region_end - region_start) // 4
    kept = [seq[i][0] for i in range(i0, n) if cls[i] == "K"]
    words = []
    pos = region_start
    for ea in kept:
        m = mn(ea)
        if m in ("LDR",) and not idc.print_operand(ea, 1).startswith("["): raise Fail("ldrlit")
        if m in ("CBZ", "CBNZ", "TBZ", "TBNZ", "B", "BR", "RET") or m.startswith("B."): raise Fail("branch_in_kept")
        if rw(ea)[3] and False: pass
        for j in range(isz(ea) // 4):
            w = word(ea + 4 * j)
            words.append(relocate(w, ea + 4 * j, pos))
            pos += 4
    if tt == tf:
        words.append(enc_b(pos, tt)); pos += 4
    else:
        words.append(enc_bcond(pos, tt, cond)); pos += 4
        words.append(enc_b(pos, tf)); pos += 4
    if len(words) > avail: raise Fail("nospace %d>%d" % (len(words), avail))
    # pad remainder with NOP? leave original (dead) bytes; use NOPs for cleanliness
    while len(words) < avail: words.append(0xD503201F)
    sl = set(seq[i][0] for i in range(n) if cls[i] == "S")
    return [(region_start + 4 * i, w) for i, w in enumerate(words)], (tt, tf), sl

def target_unsafe(fn, t):
    """True if block t reads a dispatcher-clobbered register before writing it (outside its own state slice)."""
    written = set()
    for ea in items(t, fn.bl[t].end_ea):
        r, wv, mem, wb = rw(ea)
        if ea not in fn.slice_eas:
            bad = (r - written) & fn.dclob
            if bad: return sorted(bad)
        written |= wv
    return None

def deflatten_one(fea, skip_hbs=(), apply=False):
    fn = analyze(fea, skip_hbs)
    fn.dclob = set()
    for d in fn.ds:
        for ea in items(d, fn.bl[d].end_ea):
            fn.dclob |= rw(ea)[1]
    fn.slice_eas = set()
    planned = {}; lastfails = []
    for _pass in range(3):
        fn._rvc = {}
        srcs, fails = collect_sources(fn)
        progress = False
        for src, chain in srcs:
            if src in planned: continue
            try:
                ps, tg, sl = plan(fn, src, chain)
                planned[src] = (ps, tg); fn.slice_eas |= sl; progress = True
            except Fail as e:
                fails.append((src, str(e)))
        lastfails = fails
        if not fails or not progress: break
    # safety: targets must not depend on dispatcher-provided registers
    fails = list(lastfails); patches = []
    tset = set([fn.init_target]) | set(t for ps, tg in planned.values() for t in tg)
    unsafe = {t: target_unsafe(fn, t) for t in tset}
    for src, (ps, tg) in planned.items():
        bad = [t for t in tg if unsafe.get(t)]
        if bad:
            fails.append((src, "target_reads_disp %s" % ["%x:%s" % (t, unsafe[t]) for t in bad])); continue
        patches += ps
    full = not fails and not unsafe.get(fn.init_target)
    if full: patches.append((fn.hb, enc_b(fn.hb, fn.init_target)))
    if apply:
        for ea, w in patches: ida_bytes.patch_dword(ea, w)
    return {"f": fea, "hb": fn.hb, "srcs": len(planned) + len(lastfails), "ok": len(planned), "fails": fails,
            "full": full, "nwords": len(patches)}

def deflatten(fea, apply=False, max_heads=4):
    out = []; skip = []
    for _ in range(max_heads):
        try:
            r = deflatten_one(fea, skip, apply)
        except Fail as e:
            if not out: out.append({"f": fea, "err": str(e)})
            break
        out.append(r); skip.append(r["hb"])
        if apply:
            ida_funcs.reanalyze_function(ida_funcs.get_func(fea))
        if not r["full"]: break
    return out

def debug_conn(fea, x, chain=()):
    import idc
    fn = analyze(fea)
    out = []
    blocks = [x] + list(chain)
    for bs in blocks:
        r = run_from(fn, bs, record_slot=True)
        fn.slotw |= set(a for a in r["slotw"] if fn.bl[bs].start_ea <= a < fn.bl[bs].end_ea)
    need = slice_need(fn, blocks)
    out.append("need %s slotw %s" % (need, [hex(a) for a in fn.slotw]))
    for bs in blocks:
        for ea in items(bs, fn.bl[bs].end_ea):
            out.append("  %x %-40s %s" % (ea, idc.GetDisasm(ea), "SLOT" if ea in fn.slotw else ""))
        out.append("  --")
    for r in (need or ()):
        seen = set(); todo = [p.start_ea for p in fn.bl[x].preds()]; defs = []
        while todo:
            b = todo.pop()
            if b in seen or b not in fn.bl: continue
            seen.add(b); hit = False
            for ea in reversed(items(b, fn.bl[b].end_ea)):
                if r in rw(ea)[1]:
                    defs.append("%x%s %s" % (ea, "(P)" if b in fn.prolog else "", idc.GetDisasm(ea))); hit = True; break
            if not hit: todo.extend(p.start_ea for p in fn.bl[b].preds())
        out.append("reg %d defs: %s" % (r, defs[:12]))
    return "\n".join(out)
