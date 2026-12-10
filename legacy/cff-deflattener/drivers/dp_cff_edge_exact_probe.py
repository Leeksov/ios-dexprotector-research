"""Edge-exact residual proof driver.

Runs the optimizer on an isolated reload with residual-root localization
DISABLED, so the true residual dispatcher predecessors are exposed instead of
being hidden behind a private root.  For every dispatcher edge that still
reaches the dispatcher after all non-localized rewrite passes it records:

  * the residual join block and its state store,
  * the shortest entry path to that join,
  * per incoming edge, the single-value result (ConstantResolver) and the
    finite value set (ConstantSetResolver),
  * a coarse cause classification and evidence for why the edge is not
    edge-exact.

Nothing here mutates the live plugin: a fresh disposable microcode array is
generated per function and `live.ENABLED` is restored on exit.

Driven by globals injected via idaapi.IDAPython_ExecScript:
  DP_CFF_TARGETS : iterable of function EAs (default: 0x50E3C)
  DP_CFF_OUTPUT  : output json path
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
TARGETS = tuple(
    int(value)
    for value in globals().get("DP_CFF_TARGETS", (0x50E3C,))
)
OUTPUT = Path(
    globals().get(
        "DP_CFF_OUTPUT",
        PLUGIN_DIR / "edge_exact_workflow" / "edge_exact_probe.json",
    )
)


# --- isolated reload of the optimizer (never touches live globals) ----------
live = sys.modules["dp_cff_optimizer"]
_module_name = "dp_cff_optimizer_ee_probe"
sys.modules.pop(_module_name, None)
_spec = importlib.util.spec_from_file_location(_module_name, SOURCE)
opt = importlib.util.module_from_spec(_spec)
sys.modules[_module_name] = opt
_spec.loader.exec_module(opt)
opt.ENGINE.analysis_cache.update(live.ENGINE.analysis_cache)
opt.ENGINE.full_ready.update(live.ENGINE.full_ready)
opt.LOCALIZE_RESIDUAL_DISPATCHER = False
opt.REWRITE_LOOP_TRAPS = True
opt.REWRITE_SHARED_SELECTORS = True
opt.VERIFY_AFTER_REWRITE = True
opt.VERBOSE = False

# Optional overrides so the workflow can probe budget-starved passes (e.g. the
# finite-state selector, which is skipped once the per-function deadline is hit).
_max_seconds = globals().get("DP_CFF_MAX_SECONDS")
if _max_seconds is not None:
    opt.MAX_FUNCTION_SECONDS = float(_max_seconds)
_max_clones = globals().get("DP_CFF_MAX_SELECTOR_CLONES")
if _max_clones is not None:
    opt.MAX_SELECTOR_CLONES = int(_max_clones)


def _insn_text(insn):
    if insn is None:
        return None
    for renderer in (lambda: insn._print(), lambda: str(insn)):
        try:
            text = renderer()
            if text:
                return str(text)
        except Exception:
            pass
    return "<unprintable>"


def _block_row(block, analysis):
    insns = list(opt._iter_insns(block))
    stores = [
        insn
        for insn in insns
        if opt._is_state_store(insn, analysis.state_mcode_key)
    ]
    return {
        "serial": int(block.serial),
        "type": int(block.type),
        "start_hex": "0x%X" % int(block.start),
        "preds": [int(value) for value in block.predset],
        "succs": [int(value) for value in block.succset],
        "state_store_eas": ["0x%X" % int(insn.ea) for insn in stores],
        "insns": [
            {
                "ea_hex": "0x%X" % int(insn.ea),
                "opcode": int(insn.opcode),
                "text": _insn_text(insn),
            }
            for insn in insns
        ],
    }


def _entry_path(mba, target, allowed):
    if target == 0:
        return [0]
    parent = {0: None}
    pending = [0]
    for serial in pending:
        block = mba.get_mblock(serial)
        for successor in block.succset:
            successor = int(successor)
            if successor not in allowed or successor in parent:
                continue
            parent[successor] = serial
            if successor == target:
                path = []
                cursor = target
                while cursor is not None:
                    path.append(cursor)
                    cursor = parent[cursor]
                return list(reversed(path))
            pending.append(successor)
    return []


def _scan_call_load(block, stop=None):
    """First call / load evidence in `block`, optionally stopping at `stop`."""
    call_ea = None
    load_ea = None
    for insn in opt._iter_insns(block):
        if stop is not None and opt._same_insn(insn, stop):
            break
        if insn.opcode in (ida_hexrays.m_call, ida_hexrays.m_icall):
            if call_ea is None:
                call_ea = "0x%X" % int(insn.ea)
        if insn.opcode == ida_hexrays.m_ldx:
            if load_ea is None:
                load_ea = "0x%X" % int(insn.ea)
    return call_ea, load_ea


def _classify_edge(mba, join, pred, store, reachable, deadline, state_targets):
    single = opt.ConstantResolver(mba, deadline, reachable).resolve_for_edge(
        store.l, join, store, pred
    )
    value_set = opt.ConstantSetResolver(
        mba, deadline, reachable
    ).resolve_for_edge(store.l, join, store, pred)

    evidence = []
    join_call, join_load = _scan_call_load(join, stop=store)
    pred_call = pred_load = None
    if pred is not None:
        pred_call, pred_load = _scan_call_load(pred)
    call_ea = pred_call or join_call
    load_ea = pred_load or join_load

    set_norm = None
    if value_set is not None:
        set_norm = sorted(int(v) & 0xFFFFFFFF for v in value_set)
    set_all_mapped = (
        set_norm is not None
        and len(set_norm) > 0
        and all(v in state_targets for v in set_norm)
    )

    single_mapped = (
        single is not None and (single & 0xFFFFFFFF) in state_targets
    )
    if single is not None and single_mapped:
        # Cleanly resolves to a known state: directly specializable. Residual
        # only because its predecessor is a conditional (nsucc>1) fan-in arm.
        cause = "single_value_mapped"
        evidence.append("value=0x%08X" % (single & 0xFFFFFFFF))
    elif single is not None:
        cause = "single_value_unmapped"  # resolves but not a known state
        evidence.append("value=0x%08X" % (single & 0xFFFFFFFF))
    elif set_norm is not None and set_all_mapped:
        # Finite, fully-mapped set but not collapsed to one value on this edge:
        # candidate for the conditional-edge / finite-set splitter.
        cause = "finite_set_splittable"
        evidence.append("set=%s" % [hex(v) for v in set_norm])
    elif set_norm is not None:
        cause = "finite_set_partial_map"
        evidence.append("set=%s" % [hex(v) for v in set_norm])
        evidence.append(
            "unmapped=%s"
            % [hex(v) for v in set_norm if v not in state_targets]
        )
    elif call_ea is not None:
        cause = "call_clobber"
        evidence.append("call@%s" % call_ea)
    elif load_ea is not None:
        cause = "runtime_load"
        evidence.append("ldx@%s" % load_ea)
    else:
        cause = "unknown_runtime"

    return {
        "pred": int(pred.serial) if pred is not None else None,
        "single": (single & 0xFFFFFFFF) if single is not None else None,
        "single_hex": (
            "0x%08X" % (single & 0xFFFFFFFF) if single is not None else None
        ),
        "set": [hex(v) for v in set_norm] if set_norm is not None else None,
        "set_all_mapped": set_all_mapped,
        "cause": cause,
        "evidence": evidence,
    }


def _state_targets(analysis):
    targets = {}
    for state in analysis.state_to_ea:
        targets[int(state) & 0xFFFFFFFF] = "case"
    for state in analysis.state_exit_ea:
        targets[int(state) & 0xFFFFFFFF] = "exit"
    for state in analysis.state_loop_ea:
        targets[int(state) & 0xFFFFFFFF] = "loop"
    return targets


rows = []
live_enabled = live.ENABLED
live.ENABLED = False
try:
    for function_ea in TARGETS:
        row = {
            "function_ea": function_ea,
            "function_hex": "0x%X" % function_ea,
        }
        try:
            func = ida_funcs.get_func(function_ea)
            if func is None:
                raise RuntimeError("function not found")
            analysis = opt.ENGINE._analysis(int(func.start_ea))
            state_targets = _state_targets(analysis)
            # --- pass 1: processed graph -> identify residual joins by store EA
            mba_work = opt._generate_locopt_mba(func)
            disp_work = opt._find_dispatcher_block(
                mba_work, analysis.dispatcher_ea
            )
            if disp_work is None:
                raise RuntimeError("dispatcher block not found (work)")
            opt._calibrate_state_mcode_key(mba_work, analysis, disp_work)
            result = opt.ENGINE.process(
                mba_work, audit_only=False, force_full=True
            )
            reach_work = opt._reachable_blocks(mba_work)
            work_dispatcher_reachable = disp_work.serial in reach_work
            residual_store_eas = set()
            post_residual_joins = 0
            for serial in disp_work.predset:
                serial = int(serial)
                if serial not in reach_work:
                    continue
                jb = mba_work.get_mblock(serial)
                st = [
                    insn
                    for insn in opt._iter_insns(jb)
                    if opt._is_state_store(insn, analysis.state_mcode_key)
                ]
                if len(st) == 1:
                    residual_store_eas.add(int(st[0].ea))
                    post_residual_joins += 1

            # --- pass 2: pristine graph -> clean per-edge classification
            # (avoids re-resolving on a mutated graph, which surfaced spurious
            #  partial_map / single_unmapped values)
            mba = opt._generate_locopt_mba(func)
            dispatcher = opt._find_dispatcher_block(
                mba, analysis.dispatcher_ea
            )
            if dispatcher is None:
                raise RuntimeError("dispatcher block not found (clean)")
            opt._calibrate_state_mcode_key(mba, analysis, dispatcher)
            reachable = opt._reachable_blocks(mba)
            deadline = time.monotonic() + opt.MAX_FUNCTION_SECONDS
            residual = []
            cause_hist = {}
            unresolved_total = 0
            seen_joins = set()
            for serial in list(dispatcher.predset):
                serial = int(serial)
                if serial in seen_joins:
                    continue
                join = mba.get_mblock(serial)
                stores = [
                    insn
                    for insn in opt._iter_insns(join)
                    if opt._is_state_store(insn, analysis.state_mcode_key)
                ]
                if len(stores) != 1:
                    continue
                store = stores[0]
                if int(store.ea) not in residual_store_eas:
                    continue
                seen_joins.add(serial)
                incoming = [
                    mba.get_mblock(int(p))
                    for p in join.predset
                    if int(p) in reachable
                ]
                edges = []
                if not incoming:
                    edges.append(
                        _classify_edge(
                            mba, join, None, store,
                            reachable, deadline, state_targets,
                        )
                    )
                for pred in incoming:
                    edges.append(
                        _classify_edge(
                            mba, join, pred, store,
                            reachable, deadline, state_targets,
                        )
                    )
                for edge in edges:
                    cause_hist[edge["cause"]] = (
                        cause_hist.get(edge["cause"], 0) + 1
                    )
                    unresolved_total += 1
                residual.append(
                    {
                        "join": _block_row(join, analysis),
                        "entry_path": _entry_path(mba, serial, reachable),
                        "store_ea": "0x%X" % int(store.ea),
                        "store_text": _insn_text(store),
                        "edges": edges,
                    }
                )
            unmapped_states = {
                "0x%08X" % (int(state) & 0xFFFFFFFF): (
                    analysis.state_reasons.get(state)
                )
                for state in analysis.states
                if (int(state) & 0xFFFFFFFF) not in state_targets
            }
            row.update(
                {
                    "dispatcher_ea_hex": "0x%X" % int(analysis.dispatcher_ea),
                    "dispatcher_serial": int(disp_work.serial),
                    "dispatcher_reachable": work_dispatcher_reachable,
                    "edge_exact": not work_dispatcher_reachable,
                    "reachable_count": len(reach_work),
                    "states": len(analysis.states),
                    "unmapped_states": unmapped_states,
                    "result": vars(result),
                    "post_process_residual_joins": post_residual_joins,
                    "residual_join_count": len(residual),
                    "unresolved_edge_count": unresolved_total,
                    "cause_histogram": cause_hist,
                    "residual_predecessors": residual,
                }
            )
        except Exception as exc:
            row["error"] = "%s: %s" % (exc.__class__.__name__, str(exc))
        rows.append(row)
finally:
    live.ENABLED = live_enabled

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(
    json.dumps(rows, indent=2, sort_keys=True), encoding="utf-8"
)
print("DP_CFF_EDGE_EXACT_PROBE=%s" % OUTPUT)
print(
    json.dumps(
        [
            {
                "function": row.get("function_hex"),
                "edge_exact": row.get("edge_exact"),
                "dispatcher_reachable": row.get("dispatcher_reachable"),
                "residual_joins": row.get("residual_join_count"),
                "unresolved_edges": row.get("unresolved_edge_count"),
                "causes": row.get("cause_histogram"),
                "error": row.get("error", ""),
            }
            for row in rows
        ],
        indent=2,
        sort_keys=True,
    )
)
