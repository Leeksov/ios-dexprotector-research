"""Audit the control-flow-flattening head patches (run inside IDA, read-only).

Every dispatcher removed by deflat.py ends with a `B <first real block>` written over the
head of the dispatcher (patch log entries kind "cff", note "hb <ea>"). For each of them
this script checks, on the current IDB:

  orig     the original instruction (ida_bytes.get_original_byte) is a dispatcher-head
           instruction: LDR W (state load) or SUB Xn, X29, #k (address of the state slot,
           followed by LDUR W, [Xn, #-0x100]); anything else may be a real block that was
           overwritten
  applied  the IDB holds the patched word
  log      the "old" word of the log equals the original byte of the IDB
  preds    the patched block still has a predecessor reachable from the function entry
           (0 means the whole former dispatcher became dead, which is expected when the
           head was entered only from the removed state machine)

Patches listed in data/idb/reverted_badheads.json were undone and are skipped. Writes
$DP_WORK/audit/heads.json and $DP_WORK/audit/heads.txt (summary first, then one line per
head). Analysed build only (the patch log belongs to it).

    import os; os.environ["DP_TOOLS"] = "/path/to/repo/tools"
    exec(open(os.environ["DP_TOOLS"] + "/ida/audit_heads.py").read())
"""
import os, sys, json, collections
_TOOLS = os.environ.get("DP_TOOLS") or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))   # set DP_TOOLS=<repo>/tools when exec()'d inside IDA
sys.path.insert(0, _TOOLS)
import dpenv
import ida_bytes, ida_funcs, ida_gdl


def orig_word(ea):
    return sum(ida_bytes.get_original_byte(ea + i) << (8 * i) for i in range(4))


def head_kind(ea, w):
    if (w & 0xBFC00000) == 0xB9400000 or (w & 0xBFE00C00) == 0xB8400000:
        return "ldr_state"
    if (w & 0xFF8003E0) == 0xD10003A0:          # SUB Xd, X29, #imm
        rd = w & 0x1F
        nxt = orig_word(ea + 4)
        if (nxt & 0xBFE00C00) == 0xB8400000 and ((nxt >> 5) & 0x1F) == rd:
            return "sub_state_addr"
        return "sub_x29"
    return "other"


def reachable_blocks(f):
    fc = ida_gdl.FlowChart(f, flags=ida_gdl.FC_PREDS)
    bl = {b.start_ea: b for b in fc if b.start_ea < b.end_ea}
    seen = set(); todo = [f.start_ea]
    while todo:
        x = todo.pop()
        if x in seen or x not in bl:
            continue
        seen.add(x); todo.extend(s.start_ea for s in bl[x].succs())
    return bl, seen


def run():
    log = json.load(open(dpenv.data("idb", "patches.json")))
    reverted = {e["ea"] for e in json.load(open(dpenv.data("idb", "reverted_badheads.json")))}
    heads = [e for e in log if e["kind"] == "cff" and e["note"] == "hb %s" % e["ea"] and e["ea"] not in reverted]
    rows = []; cache = {}
    for e in heads:
        hb = int(e["ea"], 16); f = ida_funcs.get_func(hb)
        o = orig_word(hb)
        row = dict(ea=e["ea"], func=e["func"], orig=head_kind(hb, o),
                   applied=ida_bytes.get_dword(hb) == int(e["new"], 16), log=o == int(e["old"], 16), preds=None)
        if f:
            if f.start_ea not in cache:
                cache[f.start_ea] = reachable_blocks(f)
            bl, seen = cache[f.start_ea]
            b = bl.get(hb)
            row["preds"] = len([p.start_ea for p in b.preds() if p.start_ea in seen]) if b else 0
        rows.append(row)
    c = collections.Counter(r["orig"] for r in rows)
    summ = {"heads": len(rows), "reverted_skipped": len(reverted), "orig": dict(c),
            "not_applied": sum(not r["applied"] for r in rows), "log_mismatch": sum(not r["log"] for r in rows),
            "no_reachable_pred": sum(r["preds"] == 0 for r in rows)}
    out = dpenv.work("audit"); os.makedirs(out, exist_ok=True)
    json.dump({"summary": summ, "rows": rows}, open(os.path.join(out, "heads.json"), "w"), indent=1)
    lines = [json.dumps(summ)] + ["%s f=%s orig=%s applied=%s log=%s reach_preds=%s" %
                                  (r["ea"], r["func"], r["orig"], r["applied"], r["log"], r["preds"]) for r in rows]
    open(os.path.join(out, "heads.txt"), "w").write("\n".join(lines) + "\n")


run()
