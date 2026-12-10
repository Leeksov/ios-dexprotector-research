"""Fast edge-exact budget test.

Runs the optimizer preflight on an isolated reload with residual-root
localization DISABLED and an overridable per-function time budget, then dumps
only the FunctionResult counters (no expensive per-edge classification).  Use
this to test whether a starved pass (e.g. the finite-state selector) converts
residual joins when given more time / a higher clone cap.

Globals (via idaapi.IDAPython_ExecScript):
  DP_CFF_TARGETS              : iterable of EAs (default 0x10A208)
  DP_CFF_MAX_SECONDS          : per-function budget (default: source value)
  DP_CFF_MAX_SELECTOR_CLONES  : clone cap override (default: source value)
  DP_CFF_OUTPUT               : output json path
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


PLUGIN_DIR = Path(__file__).resolve().parent
SOURCE = PLUGIN_DIR / "dp_cff_optimizer.py"
TARGETS = tuple(
    int(value) for value in globals().get("DP_CFF_TARGETS", (0x10A208,))
)
OUTPUT = Path(
    globals().get(
        "DP_CFF_OUTPUT",
        PLUGIN_DIR / "edge_exact_workflow" / "budget_test.json",
    )
)

live = sys.modules["dp_cff_optimizer"]
_name = "dp_cff_optimizer_budget_test"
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

_max_seconds = globals().get("DP_CFF_MAX_SECONDS")
if _max_seconds is not None:
    opt.MAX_FUNCTION_SECONDS = float(_max_seconds)
_max_clones = globals().get("DP_CFF_MAX_SELECTOR_CLONES")
if _max_clones is not None:
    opt.MAX_SELECTOR_CLONES = int(_max_clones)

rows = []
live_enabled = live.ENABLED
live.ENABLED = False
try:
    for function_ea in TARGETS:
        try:
            result = opt.dp_cff_preflight(function_ea, save=False)
        except Exception as exc:
            result = {
                "function_ea": function_ea,
                "error": "%s: %s" % (exc.__class__.__name__, str(exc)),
            }
        result["max_function_seconds"] = opt.MAX_FUNCTION_SECONDS
        result["max_selector_clones"] = opt.MAX_SELECTOR_CLONES
        rows.append(result)
finally:
    live.ENABLED = live_enabled

OUTPUT.parent.mkdir(parents=True, exist_ok=True)
OUTPUT.write_text(json.dumps(rows, indent=2, sort_keys=True), encoding="utf-8")
print("DP_CFF_BUDGET_TEST=%s" % OUTPUT)
print(
    json.dumps(
        [
            {
                "function": "0x%X" % row.get("function_ea", 0),
                "passed": row.get("passed"),
                "dispatcher_reachable": row.get("dispatcher_reachable"),
                "finite_selector_edges": row.get("finite_selector_edges"),
                "finite_selector_blocks": row.get("finite_selector_blocks"),
                "selector_clones": row.get("selector_clones"),
                "unresolved_edges": row.get("unresolved_edges"),
                "residual_selector_edges": row.get("residual_selector_edges"),
                "residual_join_edges": row.get("residual_join_edges"),
                "elapsed_ms": row.get("elapsed_ms"),
                "budget_s": row.get("max_function_seconds"),
                "error": row.get("error", ""),
            }
            for row in rows
        ],
        indent=2,
        sort_keys=True,
    )
)
