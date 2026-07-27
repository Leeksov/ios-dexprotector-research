"""Describe the live path that still reaches a CFF dispatcher after rewriting."""

from __future__ import annotations

import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

import ida_funcs


PLUGIN_DIR = Path(__file__).resolve().parent
TARGETS = tuple(
    int(value)
    for value in globals().get(
        "DP_CFF_TARGETS",
        (0x60B40, 0x7DA40, 0xE8B40, 0x116FCC),
    )
)
OUTPUT = Path(
    globals().get(
        "DP_CFF_OUTPUT",
        PLUGIN_DIR / "residual_probe.json",
    )
)

if str(PLUGIN_DIR) not in sys.path:
    sys.path.insert(0, str(PLUGIN_DIR))

optimizer = sys.modules.get("dp_cff_optimizer")
if optimizer is None:
    import dp_cff_optimizer as optimizer


def _insn_text(insn):
    for renderer in (
        lambda: insn._print(),
        lambda: str(insn),
    ):
        try:
            text = renderer()
            if text:
                return str(text)
        except Exception:
            pass
    return "<unprintable>"


def _block_row(block, analysis):
    stores = [
        insn
        for insn in optimizer._iter_insns(block)
        if optimizer._is_state_store(
            insn, analysis.state_mcode_key
        )
    ]
    return {
        "serial": int(block.serial),
        "start": int(block.start),
        "start_hex": "0x%X" % int(block.start),
        "end": int(block.end),
        "type": int(block.type),
        "preds": [int(value) for value in block.predset],
        "succs": [int(value) for value in block.succset],
        "state_stores": len(stores),
        "state_store_eas": [
            "0x%X" % int(insn.ea) for insn in stores
        ],
        "insns": [
            {
                "ea": int(insn.ea),
                "ea_hex": "0x%X" % int(insn.ea),
                "opcode": int(insn.opcode),
                "text": _insn_text(insn),
            }
            for insn in optimizer._iter_insns(block)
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


def _resolved_store_edges(
    mba, block, analysis, allowed, deadline
):
    stores = [
        insn
        for insn in optimizer._iter_insns(block)
        if optimizer._is_state_store(
            insn, analysis.state_mcode_key
        )
    ]
    if len(stores) != 1:
        return []
    store = stores[0]
    rows = []
    for pred_serial in block.predset:
        pred_serial = int(pred_serial)
        if pred_serial not in allowed:
            continue
        predecessor = mba.get_mblock(pred_serial)
        value = optimizer.ConstantResolver(
            mba, deadline, allowed
        ).resolve_for_edge(
            store.l, block, store, predecessor
        )
        rows.append(
            {
                "pred": pred_serial,
                "value": value,
                "value_hex": (
                    "0x%08X" % (int(value) & 0xFFFFFFFF)
                    if value is not None
                    else None
                ),
            }
        )
    return rows


rows = []
saved = (
    optimizer.ENABLED,
    optimizer.REWRITE_LOOP_TRAPS,
    optimizer.REWRITE_SHARED_SELECTORS,
    optimizer.VERIFY_AFTER_REWRITE,
    optimizer.VERBOSE,
)
optimizer.ENABLED = False
optimizer.REWRITE_LOOP_TRAPS = True
optimizer.REWRITE_SHARED_SELECTORS = True
optimizer.VERIFY_AFTER_REWRITE = True
optimizer.VERBOSE = False
try:
    for function_ea in TARGETS:
        row = {"function_ea": function_ea}
        try:
            func = ida_funcs.get_func(function_ea)
            if func is None:
                raise RuntimeError("function not found")
            analysis = optimizer.ENGINE._analysis(
                int(func.start_ea)
            )
            mba = optimizer._generate_locopt_mba(func)
            dispatcher = optimizer._find_dispatcher_block(
                mba, analysis.dispatcher_ea
            )
            if dispatcher is None:
                raise RuntimeError("dispatcher block not found")
            optimizer._calibrate_state_mcode_key(
                mba, analysis, dispatcher
            )
            original_dispatcher = _block_row(
                dispatcher, analysis
            )
            original_plans = optimizer._collect_join_plans(
                mba,
                analysis,
                dispatcher,
                time.monotonic()
                + optimizer.MAX_FUNCTION_SECONDS,
            )
            result = optimizer.ENGINE.process(
                mba, audit_only=False, force_full=True
            )
            reachable = optimizer._reachable_blocks(mba)
            residual_preds = [
                int(serial)
                for serial in dispatcher.predset
                if int(serial) in reachable
            ]
            residual = []
            deadline = (
                time.monotonic()
                + optimizer.MAX_FUNCTION_SECONDS
            )
            for serial in residual_preds:
                block = mba.get_mblock(serial)
                path = _entry_path(mba, serial, reachable)
                neighborhood = []
                seen = set()
                for path_serial in path[-5:]:
                    if path_serial in seen:
                        continue
                    seen.add(path_serial)
                    path_block = mba.get_mblock(path_serial)
                    path_row = _block_row(
                        path_block, analysis
                    )
                    path_row["resolved_store_edges"] = (
                        _resolved_store_edges(
                            mba,
                            path_block,
                            analysis,
                            reachable,
                            deadline,
                        )
                    )
                    neighborhood.append(path_row)
                for pred_serial in block.predset:
                    pred_serial = int(pred_serial)
                    if (
                        pred_serial in reachable
                        and pred_serial not in seen
                    ):
                        seen.add(pred_serial)
                        pred_block = mba.get_mblock(pred_serial)
                        pred_row = _block_row(
                            pred_block, analysis
                        )
                        pred_row["resolved_store_edges"] = (
                            _resolved_store_edges(
                                mba,
                                pred_block,
                                analysis,
                                reachable,
                                deadline,
                            )
                        )
                        neighborhood.append(pred_row)
                residual.append(
                    {
                        "block": _block_row(block, analysis),
                        "entry_path": path,
                        "resolved_store_edges": (
                            _resolved_store_edges(
                                mba,
                                block,
                                analysis,
                                reachable,
                                deadline,
                            )
                        ),
                        "neighborhood": neighborhood,
                    }
                )
            row.update(
                {
                    "analysis": {
                        "dispatcher_ea": int(
                            analysis.dispatcher_ea
                        ),
                        "initial_state": analysis.initial_state,
                        "state_mcode_key": list(
                            analysis.state_mcode_key
                        ),
                        "unmapped_states": {
                            "0x%08X" % int(state): (
                                analysis.state_reasons.get(state)
                            )
                            for state in analysis.states
                            if state
                            not in analysis.state_to_ea
                            and state
                            not in analysis.state_loop_ea
                            and state
                            not in analysis.state_exit_ea
                        },
                    },
                    "original_dispatcher": original_dispatcher,
                    "original_plans": [
                        asdict(plan) for plan in original_plans
                    ],
                    "result": asdict(result),
                    "actual_dispatcher_reachable": (
                        dispatcher.serial in reachable
                    ),
                    "reachable_count": len(reachable),
                    "residual_predecessors": residual,
                }
            )
        except Exception as exc:
            row["error"] = "%s: %s" % (
                exc.__class__.__name__,
                str(exc),
            )
        rows.append(row)
finally:
    (
        optimizer.ENABLED,
        optimizer.REWRITE_LOOP_TRAPS,
        optimizer.REWRITE_SHARED_SELECTORS,
        optimizer.VERIFY_AFTER_REWRITE,
        optimizer.VERBOSE,
    ) = saved

OUTPUT.write_text(
    json.dumps(rows, indent=2, sort_keys=True),
    encoding="utf-8",
)
print("DP_CFF_RESIDUAL_PROBE=%s" % OUTPUT)
print(
    json.dumps(
        [
            {
                "function_ea": row["function_ea"],
                "error": row.get("error", ""),
                "dispatcher_reachable": row.get(
                    "actual_dispatcher_reachable"
                ),
                "residual_pred_serials": [
                    item["block"]["serial"]
                    for item in row.get(
                        "residual_predecessors", []
                    )
                ],
                "result": row.get("result", {}),
            }
            for row in rows
        ],
        indent=2,
        sort_keys=True,
    )
)
