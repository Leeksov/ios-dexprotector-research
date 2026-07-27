"""Invalidate cached pseudocode for every prepared CFF function."""

from __future__ import annotations

import json
import sys

import ida_hexrays


optimizer = sys.modules["dp_cff_optimizer"]
entries = sorted(
    function_ea
    for function_ea, analysis
    in optimizer.ENGINE.analysis_cache.items()
    if not isinstance(analysis, Exception)
)
for function_ea in entries:
    ida_hexrays.mark_cfunc_dirty(
        int(function_ea), False
    )
print(
    json.dumps(
        {
            "dirtied": len(entries),
            "full_ready": len(
                optimizer.ENGINE.full_ready
            ),
        },
        indent=2,
        sort_keys=True,
    )
)
