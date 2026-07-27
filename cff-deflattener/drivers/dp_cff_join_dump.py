"""Deep-dump the residual dispatcher joins of ONE function and their
predecessor blocks, so a conditional-edge splitter can be designed against the
exact microcode. Isolated reload, LOCALIZE off; live plugin untouched.

Globals: DP_CFF_TARGET (single EA, default 0xCDCC), DP_CFF_OUTPUT.
"""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

import ida_funcs
import ida_hexrays


PLUGIN_DIR = Path(__file__).resolve().parent
SOURCE = PLUGIN_DIR / "dp_cff_optimizer.py"
TARGET = int(globals().get("DP_CFF_TARGET", 0xCDCC))
OUTPUT = Path(
    globals().get(
        "DP_CFF_OUTPUT",
        PLUGIN_DIR / "edge_exact_workflow" / ("join_dump_%X.json" % TARGET),
    )
)

live = sys.modules["dp_cff_optimizer"]
_name = "dp_cff_optimizer_join_dump"
sys.modules.pop(_name, None)
_spec = importlib.util.spec_from_file_location(_name, SOURCE)
opt = importlib.util.module_from_spec(_spec)
sys.modules[_name] = opt
_spec.loader.exec_module(opt)
opt.ENGINE.analysis_cache.update(live.ENGINE.analysis_cache)
opt.ENGINE.full_ready.update(live.ENGINE.full_ready)
opt.LOCALIZE_RESIDUAL_DISPATCHER = False
opt.VERIFY_AFTER_REWRITE = True
opt.VERBOSE = False


def itext(insn):
    if insn is None:
        return None
    for r in (lambda: insn._print(), lambda: str(insn)):
        try:
            t = r()
            if t:
                return str(t)
        except Exception:
            pass
    return "<unprintable>"


def block(b):
    tail = b.tail
    return {
        "serial": int(b.serial),
        "type": int(b.type),
        "nsucc": int(b.nsucc()),
        "start_hex": "0x%X" % int(b.start),
        "preds": [int(x) for x in b.predset],
        "succs": [int(x) for x in b.succset],
        "tail": itext(tail),
        "insns": [
            {
                "ea_hex": "0x%X" % int(i.ea),
                "op": int(i.opcode),
                "text": itext(i),
            }
            for i in opt._iter_insns(b)
        ],
    }


def state_targets(analysis):
    t = {}
    for s in analysis.state_to_ea:
        t[int(s) & 0xFFFFFFFF] = "case"
    for s in analysis.state_exit_ea:
        t[int(s) & 0xFFFFFFFF] = "exit"
    for s in analysis.state_loop_ea:
        t[int(s) & 0xFFFFFFFF] = "loop"
    return t


out = {"function": "0x%X" % TARGET}
live_enabled = live.ENABLED
live.ENABLED = False
try:
    func = ida_funcs.get_func(TARGET)
    analysis = opt.ENGINE._analysis(int(func.start_ea))
    st = state_targets(analysis)

    # pass 1: processed -> residual store EAs
    mba_w = opt._generate_locopt_mba(func)
    dw = opt._find_dispatcher_block(mba_w, analysis.dispatcher_ea)
    opt._calibrate_state_mcode_key(mba_w, analysis, dw)
    result = opt.ENGINE.process(mba_w, audit_only=False, force_full=True)
    reach_w = opt._reachable_blocks(mba_w)
    residual_eas = set()
    for s in dw.predset:
        s = int(s)
        if s not in reach_w:
            continue
        jb = mba_w.get_mblock(s)
        stores = [
            i for i in opt._iter_insns(jb)
            if opt._is_state_store(i, analysis.state_mcode_key)
        ]
        if len(stores) == 1:
            residual_eas.add(int(stores[0].ea))

    # pass 2: pristine -> dump joins + preds
    mba = opt._generate_locopt_mba(func)
    disp = opt._find_dispatcher_block(mba, analysis.dispatcher_ea)
    opt._calibrate_state_mcode_key(mba, analysis, disp)
    reachable = opt._reachable_blocks(mba)
    deadline = time.monotonic() + opt.MAX_FUNCTION_SECONDS

    load_template = opt._find_state_load_template(mba, analysis, disp)

    # Diagnose why the load template is/na found: dump the dispatcher block and
    # every ldx/mov near it with the address-key of each operand vs the
    # calibrated state_mcode_key.
    def akey(mop):
        try:
            return opt._address_key(mop)
        except Exception:
            return None
    smk = analysis.state_mcode_key
    load_cands = []
    pend = [int(disp.serial)]
    seen2 = set()
    while pend and len(seen2) < 48:
        s = int(pend.pop(0))
        if s in seen2:
            continue
        seen2.add(s)
        b = mba.get_mblock(s)
        for i in opt._iter_insns(b):
            if i.opcode in (ida_hexrays.m_ldx, ida_hexrays.m_mov):
                for role, mop in (("l", i.l), ("r", i.r)):
                    ak = akey(mop)
                    if ak is not None:
                        load_cands.append({
                            "ea": "0x%X" % int(i.ea),
                            "op": int(i.opcode),
                            "role": role,
                            "addr_key": str(ak),
                            "match": (ak == smk),
                            "text": itext(i),
                        })
        pend.extend(int(x) for x in b.succset)
    out["state_mcode_key"] = str(smk)
    out["dispatcher_block"] = block(disp)
    out["load_candidates"] = load_cands[:60]

    joins = []
    seen = set()
    for s in list(disp.predset):
        s = int(s)
        if s in seen:
            continue
        jb = mba.get_mblock(s)
        stores = [
            i for i in opt._iter_insns(jb)
            if opt._is_state_store(i, analysis.state_mcode_key)
        ]
        if len(stores) != 1 or int(stores[0].ea) not in residual_eas:
            continue
        seen.add(s)
        store = stores[0]
        preds = []
        for p in jb.predset:
            p = int(p)
            if p not in reachable:
                continue
            pb = mba.get_mblock(p)
            single = opt.ConstantResolver(
                mba, deadline, reachable
            ).resolve_for_edge(store.l, jb, store, pb)
            vset = opt.ConstantSetResolver(
                mba, deadline, reachable
            ).resolve_for_edge(store.l, jb, store, pb)
            which = None
            if pb.nsucc() >= 1:
                which = (
                    "join_is_succ[%d]"
                    % list(int(x) for x in pb.succset).index(jb.serial)
                    if jb.serial in [int(x) for x in pb.succset]
                    else "join_not_in_succs"
                )
            preds.append(
                {
                    "edge_single": (single & 0xFFFFFFFF) if single is not None else None,
                    "edge_single_hex": ("0x%08X" % (single & 0xFFFFFFFF)) if single is not None else None,
                    "edge_single_mapped": (single is not None and (single & 0xFFFFFFFF) in st),
                    "edge_set": [hex(int(v) & 0xFFFFFFFF) for v in sorted(vset)] if vset is not None else None,
                    "edge_set_all_mapped": (vset is not None and all((int(v) & 0xFFFFFFFF) in st for v in vset)),
                    "pred_is_2way": pb.nsucc() == 2,
                    "join_succ_index": which,
                    "block": block(pb),
                }
            )
        # Simulate the whole-join finite-selector decision (L2544-2583) with a
        # fresh deadline, to reveal why it did/did not fire.
        agg = opt.ConstantSetResolver(
            mba, deadline, reachable
        ).resolve_for_edge(store.l, jb, store, None)
        agg_norm = (
            sorted(int(v) & 0xFFFFFFFF for v in agg)
            if agg is not None
            else None
        )
        agg_all_mapped = (
            agg_norm is not None
            and len(agg_norm) > 0
            and all(v in st for v in agg_norm)
        )
        would_fire = bool(
            load_template is not None
            and agg_norm is not None
            and agg_all_mapped
            and 2 <= len(agg_norm) <= opt.MAX_VALUE_SET_SIZE
        )
        joins.append(
            {
                "join_serial": int(jb.serial),
                "store_ea": "0x%X" % int(store.ea),
                "store_source": itext(store.l),
                "load_template_present": load_template is not None,
                "aggregate_set": (
                    [hex(v) for v in agg_norm]
                    if agg_norm is not None
                    else None
                ),
                "aggregate_all_mapped": agg_all_mapped,
                "would_whole_join_finsel_fire": would_fire,
                "block": block(jb),
                "preds": preds,
            }
        )

    out.update(
        {
            "dispatcher_serial": int(disp.serial),
            "dispatcher_ea": "0x%X" % int(analysis.dispatcher_ea),
            "state_slot": result.state_slot,
            "states": len(analysis.states),
            "load_template": itext(load_template),
            "post_process_dispatcher_reachable": dw.serial in reach_w,
            "residual_joins": joins,
        }
    )
except Exception as exc:
    import traceback
    out["error"] = "%s: %s" % (exc.__class__.__name__, str(exc))
    out["trace"] = traceback.format_exc()
finally:
    live.ENABLED = live_enabled

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(json.dumps(out, indent=2, sort_keys=True), encoding="utf-8")
print("DP_CFF_JOIN_DUMP=%s" % OUTPUT)
print(
    json.dumps(
        {
            "function": out["function"],
            "error": out.get("error", ""),
            "residual_joins": [
                {
                    "join_serial": j["join_serial"],
                    "store_ea": j["store_ea"],
                    "npreds": len(j["preds"]),
                    "load_template": j["load_template_present"],
                    "aggregate_set": j["aggregate_set"],
                    "aggregate_all_mapped": j["aggregate_all_mapped"],
                    "would_finsel_fire": j["would_whole_join_finsel_fire"],
                    "preds": [
                        {
                            "serial": p["block"]["serial"],
                            "2way": p["pred_is_2way"],
                            "single": p["edge_single_hex"],
                            "mapped": p["edge_single_mapped"],
                            "set": p["edge_set"],
                        }
                        for p in j["preds"]
                    ],
                }
                for j in out.get("residual_joins", [])
            ],
        },
        indent=2,
    )
)
