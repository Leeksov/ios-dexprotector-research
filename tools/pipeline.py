#!/usr/bin/env python3
"""Full static analysis of one ios_runtime build.

usage: pipeline.py <ios_runtime> [--app App.app] [--out DIR] [--wb] [--no-emu] [--check DATA_DIR]

Steps (each one a tool of this repository, run with DP_BUILD pointing at the new build file):
  1. locate        tools/locate/locate.py        -> OUT/build/<sha256>.json
  2. bootstrap     tools/emu/emu_boot.py         -> OUT/maps/got_map.json  (runtime GOT map)
  3. decrypt       tools/decrypt/static_decrypt.py -> OUT/decrypted/*, OUT/maps/strings.tsv
  4. ObjC names    tools/decrypt/objc_names.py   -> OUT/maps/objc_names.json
  5. white-box     tools/whitebox/wb_extract.py  -> OUT/maps/wb_keys.json, wb_input_matrix_M.txt (--wb, slow)
  6. bundle HMAC   tools/decrypt/verify_blob23.py -> OUT/reports/blob23.txt (--app)
  7. summary       OUT/summary.md, OUT/summary.json

The output tree mirrors data/ (decrypted/, maps/). With --check DIR every
produced file that also exists under DIR is compared byte for byte; the default
is the repository's data/ directory when the binary is the analysed build.
"""
import argparse, hashlib, json, os, shutil, subprocess, sys, time

TOOLS = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(TOOLS)
sys.path.insert(0, TOOLS)
import dpbuild                                       # noqa: E402

PY = sys.executable


def run(step, args, env, log):
    t = time.time()
    p = subprocess.run([PY] + args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    open(log, "w").write(p.stdout)
    print("%-12s %s (%.1fs)%s" % (step, "ok" if p.returncode == 0 else "FAILED rc=%d" % p.returncode, time.time() - t,
                                  "" if p.returncode == 0 else "  see " + log))
    return p.returncode, p.stdout


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def compare(out, ref):
    """[(relative path, status)] for every produced file that also exists under ref."""
    rows = []
    pairs = [("decrypted/" + f, "decrypted/" + f) for f in
             ("content1.bin", "content10.bin", "content10.txt", "content11.bin", "content11.txt",
              "content7.txt", "content8.txt", "content9_l1.bin")]
    pairs += [("maps/" + f, "maps/" + f) for f in ("got_map.json", "objc_names.json", "strings.tsv",
                                                    "wb_keys.json", "wb_input_matrix_M.txt")]
    pairs += [("maps/wb_unwrapped_keys.txt", "maps/wb_unwrapped_keys.txt")]
    for mine, theirs in pairs:
        a, b = os.path.join(out, mine), os.path.join(ref, theirs)
        if not os.path.exists(a) or not os.path.exists(b):
            continue
        same = open(a, "rb").read() == open(b, "rb").read()
        note = ""
        if not same and mine.endswith("strings.tsv"):
            note = strings_diff(a, b)
        rows.append((mine, "identical" if same else "DIFFERENT" + note))
    return rows


def strings_diff(a, b):
    A = [l.split("\t") for l in open(a).read().splitlines()]
    B = [l.split("\t") for l in open(b).read().splitlines()]
    if len(A) != len(B):
        return " (%d vs %d rows)" % (len(A), len(B))
    label = sum(1 for x, y in zip(A, B) if x[0] == y[0] and x[2:] == y[2:] and x[1] != y[1])
    other = [x[0] for x, y in zip(A, B) if x[0] != y[0] or x[2:] != y[2:]]
    return " (function label only: %d rows; callsite/blob/plaintext differ: %d rows %s)" % (label, len(other), other[:5])


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("binary")
    ap.add_argument("--app", help="App.app bundle for the bundle HMAC check")
    ap.add_argument("--out", help="output directory (default: $DP_WORK/pipeline/<sha256[:12]>)")
    ap.add_argument("--wb", action="store_true", help="run the white-box key extraction (several minutes)")
    ap.add_argument("--no-emu", action="store_true", help="skip the bootstrap emulation")
    ap.add_argument("--check", help="compare outputs with this data directory (default: data/ for the analysed build)")
    ap.add_argument("--ref", help="reference signatures (default: locate.py default)")
    a = ap.parse_args()

    binpath = os.path.abspath(a.binary)
    h = dpbuild.sha256_of(binpath)
    work = os.environ.get("DP_WORK", os.path.join(REPO, "work"))
    out = os.path.abspath(a.out or os.path.join(work, "pipeline", h[:12]))
    for d in ("build", "decrypted", "maps", "reports", "logs"):
        os.makedirs(os.path.join(out, d), exist_ok=True)
    L = lambda n: os.path.join(out, "logs", n + ".log")
    build = os.path.join(out, "build", h + ".json")
    env = dict(os.environ, DP_BIN=binpath, DP_WORK=work, DP_DECRYPTED=os.path.join(out, "decrypted"))
    status = {}

    args = [os.path.join(TOOLS, "locate", "locate.py"), binpath, "-o", build]
    if a.no_emu:
        args.append("--no-emu")
    if a.ref:
        args += ["--ref", a.ref]
    status["locate"], _ = run("locate", args, env, L("locate"))
    if status["locate"]:
        sys.exit(1)
    os.makedirs(os.path.join(work, "build"), exist_ok=True)
    shutil.copyfile(build, os.path.join(work, "build", h + ".json"))
    env["DP_BUILD"] = build
    bi = dpbuild.load(build)

    if not a.no_emu:
        boot = os.path.join(out, "reports", "boot.json")
        status["bootstrap"], _ = run("bootstrap", [os.path.join(TOOLS, "emu", "emu_boot.py"), binpath, boot], env, L("bootstrap"))
        if not status["bootstrap"]:
            got = json.load(open(boot))["got_map"]
            json.dump(got, open(os.path.join(out, "maps", "got_map.json"), "w"), indent=0)
    status["decrypt"], _ = run("decrypt", [os.path.join(TOOLS, "decrypt", "static_decrypt.py"), binpath,
                                            os.path.join(out, "decrypted")], env, L("decrypt"))
    dec = os.path.join(out, "decrypted")
    if not status["decrypt"]:
        shutil.move(os.path.join(dec, "strings.tsv"), os.path.join(out, "maps", "strings.tsv"))
        shutil.move(os.path.join(dec, "wb_keys.txt"), os.path.join(out, "maps", "wb_unwrapped_keys.txt"))
    status["objc_names"], _ = run("objc_names", [os.path.join(TOOLS, "decrypt", "objc_names.py"), binpath,
                                                  os.path.join(dec, "content9_l1.bin"), "-o",
                                                  os.path.join(out, "maps", "objc_names.json")], env, L("objc_names"))
    if a.wb:
        status["whitebox"], _ = run("whitebox", [os.path.join(TOOLS, "whitebox", "wb_extract.py"), binpath,
                                                 os.path.join(dec, "content9_l1.bin"), "-o",
                                                 os.path.join(out, "maps", "wb_keys.json"), "--matrix",
                                                 os.path.join(out, "maps", "wb_input_matrix_M.txt")], env, L("whitebox"))
    blob23 = None
    if a.app:
        rc, txt = run("bundle_hmac", [os.path.join(TOOLS, "decrypt", "verify_blob23.py"), binpath, a.app,
                                      os.path.join(dec, "content11.bin")], env, L("bundle_hmac"))
        status["bundle_hmac"] = rc
        open(os.path.join(out, "reports", "blob23.txt"), "w").write(txt)
        blob23 = txt.strip().splitlines()[-1] if txt.strip() else None

    ref = a.check
    if ref is None and os.path.abspath(bi.path) != os.path.abspath(dpbuild.DEFAULT) and h == dpbuild.load().sha256:
        ref = os.path.join(REPO, "data")
    checks = compare(out, ref) if ref else []
    summary(out, bi, binpath, status, blob23, checks, ref)


def summary(out, bi, binpath, status, blob23, checks, ref):
    js = bi.js
    v = js["values"]
    det = sorted((n, a) for n, a in js["symbols"].items() if n.startswith("rasp_check_"))
    S = {"binary": binpath, "sha256": bi.sha256, "uuid": js["build"]["uuid"], "protector_build": bi.protector_build,
         "steps": {k: ("ok" if r == 0 else "failed") for k, r in status.items()}, "values": v,
         "keys": js.get("keys", {}), "blobs": js["blobs"], "detectors_located": len(det), "bundle_hmac": blob23,
         "checks": checks, "check_dir": ref}
    json.dump(S, open(os.path.join(out, "summary.json"), "w"), indent=1)
    sy, da = js["symbols"], js["data"]
    md = ["# ios_runtime analysis", "",
          "| | |", "|---|---|",
          "| Binary | `%s` |" % binpath,
          "| SHA-256 | `%s` |" % bi.sha256,
          "| UUID | `%s` |" % js["build"]["uuid"],
          "| Protector build | `%s` |" % bi.protector_build,
          "| Functions found | %d |" % v["functions_found"],
          "| Named functions matched | %s / %s |" % (v.get("sig_functions_matched", "-"), v.get("sig_functions_total", "-")),
          "| Named globals matched | %s / %s |" % (v.get("sig_globals_matched", "-"), v.get("sig_globals_total", "-")),
          "| Runtime GOT slots | %d (emulated binding differs in %s) |" % (len(js["got_map"]), v.get("emu_got_mismatch", "-")),
          "| String call sites | %d |" % len(js["string_sites"]),
          "", "## Steps", "", "| Step | Result |", "|---|---|"]
    md += ["| %s | %s |" % (k, "ok" if r == 0 else "failed") for k, r in status.items()]
    md += ["", "## Bootstrap and crypto anchors", "", "| Item | Value |", "|---|---|"]
    for n in ("hook_malloc", "dp_bootstrap_lazy_init", "excl_monitor_probe", "dp_decrypt_section", "mbedtls_hkdf",
              "wb_aes_cbc_decrypt", "wb_aes_kwp_unwrap", "dp_string_decrypt", "dp_parse_config_tlv"):
        if n in sy:
            md.append("| `%s` | `%s` |" % (n, sy[n]))
    for n in ("hkdf_salt", "g_bootstrap_done", "wb_table_ptr", "string_keytab", "g_runtime_config", "vtable"):
        if n in da:
            md.append("| `%s` | `%s` |" % (n, da[n]))
    md.append("| info bytes (c10, c9, bundle HMAC) | `%#x`, `%#x`, `%s` |" % (
        v["info_content10"], v["info_content9"], "%#x" % v["info_bundle_hmac"] if "info_bundle_hmac" in v else "-"))
    md.append("| STLXR status register | `w%d` |" % v["excl_status_reg"])
    for k, (a, n) in js["blobs"].items():
        md.append("| white-box input `%s` | `%s` (%d bytes) |" % (k, a, n))
    for k, key in js.get("keys", {}).items():
        md.append("| key `%s` | `%s` |" % (k, key))
    if blob23:
        md += ["", "## Bundle HMAC", "", blob23]
    md += ["", "## Detector entry points located (%d)" % len(det), "", "| Function | Address |", "|---|---|"]
    md += ["| `%s` | `%s` |" % (n, a) for n, a in sorted(det, key=lambda x: int(x[1], 16))]
    if checks:
        md += ["", "## Comparison with `%s`" % ref, "", "| File | Result |", "|---|---|"]
        md += ["| `%s` | %s |" % c for c in checks]
    open(os.path.join(out, "summary.md"), "w").write("\n".join(md) + "\n")
    print("summary: %s" % os.path.join(out, "summary.md"))
    for c in checks:
        print("  %-32s %s" % c)


if __name__ == "__main__":
    main()
