# faster drop-in for deflat.reach_values (precomputed preds / per-block defs); installed by monkeypatching
import idc
import deflat
from deflat import Fail

def _prep(fn):
    if "_P" in fn.__dict__: return
    fn._P = {b: [p.start_ea for p in blk.preds()] for b, blk in fn.bl.items()}
    fn._D = {}
    for b, blk in fn.bl.items():
        defs = []
        for ea in reversed(deflat.items(b, blk.end_ea)):
            try: wv = deflat.rw(ea)[1]
            except Fail: wv = set(range(32))
            defs.append((ea, wv))
        fn._D[b] = defs

def reach_values(fn, x, regs):
    _prep(fn)
    out = {}
    cache = fn.__dict__.setdefault("_rvc", {})
    for r in regs:
        key = (x, r)
        if key in cache:
            v = cache[key]
        else:
            vals = set(); bad = False
            seen = set(); todo = list(fn._P.get(x, []))
            while todo and not bad:
                b = todo.pop()
                if b in seen or b not in fn.bl: continue
                seen.add(b); hit = False
                for ea, wv in fn._D[b]:
                    if r in wv:
                        hit = True
                        if b in fn.prolog: vals.add(("snap",))
                        elif deflat.mn(ea) in ("MOV", "MOVZ", "MOVN") and idc.get_operand_type(ea, 1) == idc.o_imm:
                            vals.add(idc.get_operand_value(ea, 1) & 0xffffffffffffffff)
                        else: bad = True
                        break
                if not hit: todo.extend(fn._P.get(b, []))
            if ("snap",) in vals:
                vals.discard(("snap",)); vals.add(fn.snapregs.get(r, None))
            if None in vals: bad = True
            v = None if (bad or len(vals) != 1) else vals.pop()
            cache[key] = v
        if v is None:
            preds = fn._P.get(x, [])
            er = fn.entry_regs.get(x)
            if er is not None and preds and all(p in fn.ds for p in preds) and r in er:
                out[r] = er[r]; fn.__dict__.setdefault("_dispreg", set()).add((x, r)); continue
            return None
        out[r] = v
    return out
