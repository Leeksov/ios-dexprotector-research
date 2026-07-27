"""Load the optimizer source under an isolated module and preflight targets."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path


PLUGIN_DIR = Path(__file__).resolve().parent
SOURCE = PLUGIN_DIR / "dp_cff_optimizer.py"
TARGETS = tuple(
    int(value)
    for value in globals().get(
        "DP_CFF_TARGETS", (0x50E3C,)
    )
)
OUTPUT = Path(
    globals().get(
        "DP_CFF_OUTPUT",
        PLUGIN_DIR / "dev_preflight.json",
    )
)

live = sys.modules["dp_cff_optimizer"]
module_name = "dp_cff_optimizer_dev"
sys.modules.pop(module_name, None)
spec = importlib.util.spec_from_file_location(
    module_name, SOURCE
)
dev = importlib.util.module_from_spec(spec)
sys.modules[module_name] = dev
spec.loader.exec_module(dev)
dev.ENGINE.analysis_cache.update(
    live.ENGINE.analysis_cache
)
dev.ENGINE.full_ready.update(live.ENGINE.full_ready)
dev.VERBOSE = False
dev.LOCALIZE_RESIDUAL_DISPATCHER = bool(
    globals().get("DP_CFF_LOCALIZE", True)
)

rows = []
live_enabled = live.ENABLED
live.ENABLED = False
try:
    for function_ea in TARGETS:
        try:
            rows.append(
                dev.dp_cff_preflight(
                    function_ea, save=False
                )
            )
        except Exception as exc:
            rows.append(
                {
                    "function_ea": function_ea,
                    "error": "%s: %s"
                    % (exc.__class__.__name__, str(exc)),
                    "passed": False,
                }
            )
finally:
    live.ENABLED = live_enabled

OUTPUT.write_text(
    json.dumps(rows, indent=2, sort_keys=True),
    encoding="utf-8",
)
print("DP_CFF_DEV_PREFLIGHT=%s" % OUTPUT)
print(
    json.dumps(
        [
            {
                "function_ea": row.get("function_ea"),
                "passed": row.get("passed"),
                "error": row.get("error", ""),
                "dispatcher_reachable": row.get(
                    "dispatcher_reachable"
                ),
                "localized_edges": row.get(
                    "localized_dispatcher_edges"
                ),
                "localized_blocks": row.get(
                    "localized_dispatcher_blocks"
                ),
                "remaining_blocks": row.get(
                    "remaining_blocks"
                ),
            }
            for row in rows
        ],
        indent=2,
        sort_keys=True,
    )
)
