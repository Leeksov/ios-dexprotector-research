"""Probe exact finite state sets after all non-localized rewrite passes."""

from __future__ import annotations

import importlib.util
import json
import sys
import time
from pathlib import Path

import ida_funcs


PLUGIN_DIR = Path(__file__).resolve().parent
SOURCE = PLUGIN_DIR / "dp_cff_optimizer.py"
TARGETS = tuple(
    int(value)
    for value in globals().get(
        "DP_CFF_TARGETS", (0x3CF24,)
    )
)
OUTPUT = Path(
    globals().get(
        "DP_CFF_OUTPUT",
        PLUGIN_DIR / "set_probe.json",
    )
)

live = sys.modules["dp_cff_optimizer"]
module_name = "dp_cff_optimizer_set_probe"
sys.modules.pop(module_name, None)
spec = importlib.util.spec_from_file_location(
    module_name, SOURCE
)
optimizer = importlib.util.module_from_spec(spec)
sys.modules[module_name] = optimizer
spec.loader.exec_module(optimizer)
optimizer.ENGINE.analysis_cache.update(
    live.ENGINE.analysis_cache
)
optimizer.LOCALIZE_RESIDUAL_DISPATCHER = False
optimizer.VERIFY_AFTER_REWRITE = True
optimizer.VERBOSE = False

rows = []
live_enabled = live.ENABLED
live.ENABLED = False
try:
    for function_ea in TARGETS:
        row = {"function_ea": function_ea}
        try:
            analysis = optimizer.ENGINE._analysis(
                function_ea
            )
            func = ida_funcs.get_func(function_ea)
            mba = optimizer._generate_locopt_mba(func)
            dispatcher = optimizer._find_dispatcher_block(
                mba, analysis.dispatcher_ea
            )
            optimizer._calibrate_state_mcode_key(
                mba, analysis, dispatcher
            )
            result = optimizer.ENGINE.process(
                mba, audit_only=False, force_full=True
            )
            load_template = optimizer._find_state_load_template(
                mba, analysis, dispatcher
            )
            reachable = optimizer._reachable_blocks(
                mba, {dispatcher.serial}
            )
            joins = []
            for join_serial in list(dispatcher.predset):
                join_serial = int(join_serial)
                if join_serial not in reachable:
                    continue
                join = mba.get_mblock(join_serial)
                stores = [
                    insn
                    for insn in optimizer._iter_insns(join)
                    if optimizer._is_state_store(
                        insn,
                        analysis.state_mcode_key,
                    )
                ]
                if len(stores) != 1:
                    continue
                store = stores[0]
                deadline = (
                    time.monotonic()
                    + optimizer.MAX_FUNCTION_SECONDS
                )
                all_values = optimizer.ConstantSetResolver(
                    mba, deadline, reachable
                ).resolve_for_edge(
                    store.l, join, store, None
                )
                incoming = {}
                for pred_serial in list(join.predset):
                    pred_serial = int(pred_serial)
                    if pred_serial not in reachable:
                        continue
                    pred = mba.get_mblock(pred_serial)
                    values = (
                        optimizer.ConstantSetResolver(
                            mba, deadline, reachable
                        ).resolve_for_edge(
                            store.l,
                            join,
                            store,
                            pred,
                        )
                    )
                    incoming[str(pred_serial)] = (
                        sorted(values)
                        if values is not None
                        else None
                    )
                joins.append(
                    {
                        "join": join_serial,
                        "all_values": (
                            sorted(all_values)
                            if all_values is not None
                            else None
                        ),
                        "incoming": incoming,
                    }
                )
            row.update(
                {
                    "result": vars(result),
                    "load_template": (
                        load_template._print()
                        if load_template is not None
                        else None
                    ),
                    "joins": joins,
                }
            )
        except Exception as exc:
            row["error"] = "%s: %s" % (
                exc.__class__.__name__,
                str(exc),
            )
        rows.append(row)
finally:
    live.ENABLED = live_enabled

OUTPUT.write_text(
    json.dumps(rows, indent=2, sort_keys=True),
    encoding="utf-8",
)
print("DP_CFF_SET_PROBE=%s" % OUTPUT)
print(
    json.dumps(
        [
            {
                "function_ea": row["function_ea"],
                "error": row.get("error", ""),
                "joins": row.get("joins", []),
            }
            for row in rows
        ],
        indent=2,
        sort_keys=True,
    )
)
