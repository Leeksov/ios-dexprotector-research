"""Batch preflight and real F5 validation in a disposable IDA process."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import ida_auto
import ida_hexrays
import ida_idaapi
import ida_kernwin
import ida_lines
import ida_pro


PLUGIN_PATH = Path(
    "/path/to/Documents/dexprotector research/"
    "revolut_ios_runtime/analysis/ida_plugin/dp_cff_optimizer.py"
)
CACHE_PATH = Path(
    "/path/to/Documents/dexprotector research/"
    "revolut_ios_runtime/Payload/Revolut.app/Frameworks/"
    "ios_runtime.framework/ios_runtime.dp_cff_cache.json"
)


def save_progress(path, results, total):
    path.write_text(
        json.dumps(
            {
                "total": total,
                "checked": len(results),
                "preflight_passed": sum(
                    bool(item.get("preflight_passed"))
                    for item in results
                ),
                "decompiled": sum(
                    bool(item.get("decompiled"))
                    for item in results
                ),
                "results": results,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def main():
    if len(sys.argv) < 4:
        print(
            "usage: script.py <addresses-json> "
            "<output-dir> <progress-json>"
        )
        ida_pro.qexit(2)
        return
    addresses = [
        (
            int(value, 0)
            if isinstance(value, str)
            else int(value)
        )
        for value in json.loads(
            Path(sys.argv[1]).read_text(encoding="utf-8")
        )
    ]
    output_dir = Path(sys.argv[2])
    progress_path = Path(sys.argv[3])
    output_dir.mkdir(parents=True, exist_ok=True)

    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays is unavailable")
    namespace = {
        "__file__": str(PLUGIN_PATH),
        "__name__": "__main__",
    }
    ida_idaapi.IDAPython_ExecScript(
        str(PLUGIN_PATH), namespace
    )
    ida_idaapi.dp_cff_script_globals = namespace
    namespace["MAX_FUNCTION_SECONDS"] = 10.0
    namespace["ENGINE"].clear_cache()
    namespace["dp_cff_load_cache"](CACHE_PATH)

    results = []
    for function_ea in addresses:
        item = {"function_ea": function_ea}
        started = time.monotonic()
        try:
            preflight = namespace["dp_cff_preflight"](
                function_ea, save=False
            )
            item["preflight_ms"] = int(
                (time.monotonic() - started) * 1000
            )
            item["preflight_passed"] = bool(
                preflight.get("passed")
            )
            if not item["preflight_passed"]:
                item["preflight"] = preflight

            started = time.monotonic()
            cfunc = ida_hexrays.decompile(function_ea)
            item["decompile_ms"] = int(
                (time.monotonic() - started) * 1000
            )
            if cfunc is None:
                item["decompiled"] = False
                item["error"] = "Hex-Rays returned no cfunc"
            else:
                pseudocode = "\n".join(
                    ida_lines.tag_remove(line.line)
                    for line in cfunc.get_pseudocode()
                )
                item["decompiled"] = True
                item["pseudocode_chars"] = len(pseudocode)
                (
                    output_dir
                    / ("0x%X.c" % function_ea)
                ).write_text(
                    pseudocode + "\n", encoding="utf-8"
                )
        except Exception as exc:
            item["decompiled"] = False
            item["error"] = "%s: %s" % (
                exc.__class__.__name__,
                str(exc),
            )
        results.append(item)
        save_progress(
            progress_path, results, len(addresses)
        )

    failed = any(
        not item.get("preflight_passed")
        or not item.get("decompiled")
        for item in results
    )
    ida_pro.qexit(1 if failed else 0)


main()
