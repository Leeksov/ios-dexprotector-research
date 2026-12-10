#!/usr/bin/env python3
"""Emulate the ios_runtime bootstrap (malloc-interpose lazy init) with unicorn.

usage: emu_boot.py <ios_runtime> <out.json> [--inits] [--base 0x100000000] [--build build.json]

Addresses come from the build file (tools/locate/locate.py). Writes:
  out.json               runs, dlopen/dlsym names, raw SVCs, notes, trace of named calls,
                         string decryptions, runtime GOT map (slot -> symbol)
  out.json.dec_<va>.bin  plaintext of every section decrypted by dp_decrypt_section
  out.json.content.bin   __DATA0,__content0 after the run
  out.json.got.bin       raw __got after the run
"""
import argparse, json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "locate"))
import dpbuild
from macho import MachO
from a64 import Scan
from bootemu import Boot

TRACE = ("dp_decrypt_section", "mbedtls_hkdf", "mbedtls_md_info_from_type", "wb_set_tables", "wb_aes_cbc_decrypt",
         "dp_find_section_by_hash", "dp_read_section_value", "dp_image_has_no_marker", "rasp_save_macho_header_copy",
         "rasp_api_set_debugger")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("binary")
    ap.add_argument("out")
    ap.add_argument("--inits", action="store_true", help="also run the constructors after the bootstrap")
    ap.add_argument("--base", default="0x100000000")
    ap.add_argument("--build")
    a = ap.parse_args()
    bi = dpbuild.load(a.build) if a.build else dpbuild.for_binary(a.binary)
    m = MachO(open(a.binary, "rb").read())
    base = int(a.base, 16)
    b = Boot(m, base, bi.sym("dp_bootstrap_lazy_init"), bi.sym("excl_monitor_probe"), bi.val("excl_status_reg"),
             Scan(m).starts, bi.data("g_bootstrap_done") if bi.has_data("g_bootstrap_done") else None)
    b.watch_calls({bi.sym(n): n for n in TRACE if bi.has_sym(n)})
    if bi.has_sym("dp_decrypt_section"):
        b.dump_decrypt(bi.sym("dp_decrypt_section"), a.out)
    strdec = []
    sd = bi.sym("dp_string_decrypt")
    b.on_return(sd, lambda x: (x[0], x[1], x[2]),
                lambda c: strdec.append(["%x" % (c[0] - base), c[2], b.e.read(c[1], min(c[2], 512)).hex()]))
    runs = b.run()
    if a.inits:
        for f in bi.init_funcs:
            runs.append(("init_%x" % f, b.call(f, (0,)), len(strdec)))
    got = b.got_map()
    va, n = bi.section("__DATA0,__content0")
    open(a.out + ".content.bin", "wb").write(b.e.read(base + va, n))
    ga, gn = bi.got
    open(a.out + ".got.bin", "wb").write(b.e.read(base + ga, gn))
    log = {"base": hex(base), "runs": runs, "dlopen": b.dlopen, "dlsym": b.syms, "svc": b.svc, "notes": b.notes,
           "trace": b.trace, "dumps": b.dumps, "strdec": strdec,
           "got_map": {"%#x" % k: v for k, v in sorted(got.items()) if k not in bi.bound}}
    json.dump(log, open(a.out, "w"), indent=1)
    print("runs", runs)
    print("dlsym", len(b.syms), "GOT slots bound", len(log["got_map"]), "sections dumped", len(b.dumps),
          "svc", len(b.svc))


if __name__ == "__main__":
    main()
