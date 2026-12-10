"""Headless, disposable Hex-Rays validation for one prepared CFF function."""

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


def finish(code):
    ida_pro.qexit(int(code))


def main():
    if len(sys.argv) < 3:
        print("usage: script.py <ea> <output-json>")
        finish(2)
        return
    function_ea = int(sys.argv[1], 0)
    output_path = Path(sys.argv[2])
    ida_auto.auto_wait()
    if not ida_hexrays.init_hexrays_plugin():
        raise RuntimeError("Hex-Rays is unavailable")

    old = getattr(ida_idaapi, "dp_cff_script_globals", None)
    if old is not None:
        old["dp_cff_uninstall"]()
        old["sys"].modules.pop("dp_cff_core", None)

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

    started = time.monotonic()
    try:
        preflight = namespace["dp_cff_preflight"](
            function_ea, save=False
        )
    except Exception as exc:
        analysis = namespace["ENGINE"].analysis_cache.get(
            function_ea
        )
        function = namespace["ida_funcs"].get_func(
            function_ea
        )
        mba = namespace["_generate_locopt_mba"](function)
        output_path.write_text(
            json.dumps(
                {
                    "function_ea": function_ea,
                    "error": "%s: %s"
                    % (exc.__class__.__name__, str(exc)),
                    "dispatcher_ea": (
                        int(analysis.dispatcher_ea)
                        if analysis is not None
                        else None
                    ),
                    "function_range": [
                        int(function.start_ea),
                        int(function.end_ea),
                    ],
                    "microblocks": [
                        {
                            "serial": serial,
                            "start": int(
                                mba.get_mblock(serial).start
                            ),
                            "end": int(
                                mba.get_mblock(serial).end
                            ),
                        }
                        for serial in range(mba.qty)
                    ],
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        finish(3)
        return
    preflight_ms = int((time.monotonic() - started) * 1000)
    function = namespace["ida_funcs"].get_func(function_ea)
    analysis = namespace["ENGINE"].analysis_cache[function_ea]
    namespace["ENABLED"] = False
    mba = namespace["_generate_locopt_mba"](function)
    dispatcher = namespace["_find_dispatcher_block"](
        mba, analysis.dispatcher_ea
    )
    namespace["_calibrate_state_mcode_key"](
        mba, analysis, dispatcher
    )
    rewrite = namespace["ENGINE"].process(
        mba, audit_only=False, force_full=True
    )
    rewritten_cfg = []
    for serial in range(mba.qty):
        block = mba.get_mblock(serial)
        instructions = []
        insn = block.head
        while insn is not None:
            instructions.append(insn.dstr())
            insn = insn.next
        rewritten_cfg.append(
            {
                "serial": serial,
                "type": int(block.type),
                "start": int(block.start),
                "end": int(block.end),
                "preds": [
                    int(value) for value in block.predset
                ],
                "succs": [
                    int(value) for value in block.succset
                ],
                "instructions": instructions,
            }
        )
    namespace["ENABLED"] = True
    output_path.write_text(
        json.dumps(
            {
                "function_ea": function_ea,
                "preflight_ms": preflight_ms,
                "preflight": preflight,
                "rewrite": namespace["asdict"](rewrite),
                "rewritten_cfg": rewritten_cfg,
                "decompile": "running",
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    started = time.monotonic()
    cfunc = ida_hexrays.decompile(function_ea)
    decompile_ms = int((time.monotonic() - started) * 1000)
    pseudocode = (
        "\n".join(
            ida_lines.tag_remove(line.line)
            for line in cfunc.get_pseudocode()
        )
        if cfunc is not None
        else ""
    )
    output_path.write_text(
        json.dumps(
            {
                "function_ea": function_ea,
                "preflight_ms": preflight_ms,
                "preflight": preflight,
                "decompile_ms": decompile_ms,
                "pseudocode": pseudocode,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    finish(0 if cfunc is not None else 1)


main()
