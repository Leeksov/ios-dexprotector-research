# Tooling & workflow

## Pipeline

```mermaid
flowchart TB
    BIN[("ios_runtime")] --> I1
    subgraph IDA["IDA Pro 9.x + IDAPython + unicorn (inside IDA)"]
        I1["deflat.py / deflat2.py<br/>CFF removal"] --> I2["fold.py<br/>constant tables"]
        I2 --> I3["repair_stp.py / manual.py<br/>fixes"]
        I3 --> I4["apply_imports.py<br/>247 GOT names + SDK prototypes"]
        I4 --> I5["apply_strings.py<br/>384 string comments"]
        I5 --> I6["apply_pending.py<br/>rasp_* / dp_* names"]
    end
    BIN --> E1
    subgraph OFF["offline Python"]
        E1["emu/emu_boot.py · emu/chomper_run.py<br/>bootstrap emulation → GOT map, section dumps"] --> D1
        D1["decrypt/static_decrypt.py<br/>HKDF + GCM + WB + CTR → all sections, 384 strings"] --> D2["decrypt/objc_names.py<br/>348 ObjC names"]
        D1 --> D3["decrypt/verify_blob23.py<br/>bundle HMAC set"]
        D1 --> W1["whitebox/wb_extract.py<br/>DFA → AES-256 key + M"]
        D1 --> N1["netcfg/make_cfg.py<br/>config builder"]
        D1 --> B1["bench/bench.py<br/>94 scenarios"]
        E2["emu/svc_emu.py · svc_sweep.py · ci_emu.py<br/>syscall + integrity probes"]
    end
    E1 -.->|got_map| I4
    D1 -.->|strings| I5
    D2 -.->|objc names| IDA
```

## Layout

```
tools/
  dpenv.py          shared paths (DP_BIN, DP_APP, DP_ROOTFS, DP_WORK)
  ida/              run inside IDA (set DP_TOOLS=<repo>/tools when exec()'d)
  emu/              unicorn / Chomper harnesses (lite_emu.py loads DP_BIN directly)
  decrypt/          fully static decryptors
  whitebox/         white-box AES analysis + model
  netcfg/           runtime-config TLV builder
  bench/            Chomper test bench
data/
  decrypted/        plaintext virtual sections
  maps/             GOT map, strings, ObjC names, SVC table, WB keys/matrix, cfstrings
  idb/              IDB patch log, reverted patches, rename list
  bench/            result matrices
legacy/             v1 of this repo (Hex-Rays microcode deflattener, older notes)
```

## Setup

The expected input is the decrypted Revolut 10.159 (33817) bundle listed in
the [README](../README.md#target); verify `ios_runtime` with
`shasum -a 256` before running the tools.

```bash
python3 -m pip install -r requirements.txt
export DP_BIN=/path/to/Frameworks/ios_runtime.framework/ios_runtime
export DP_APP=/path/to/Payload/App.app          # for verify_blob23
export DP_ROOTFS=/path/to/chomper/rootfs/ios    # for the bench
```

Static decryption (no emulation of the protector except the white-box call):

```bash
python3 tools/decrypt/static_decrypt.py "$DP_BIN" work/out
python3 tools/decrypt/objc_names.py "$DP_BIN" data/decrypted/content9_l1.bin
python3 tools/decrypt/verify_blob23.py "$DP_BIN" "$DP_APP"
python3 tools/whitebox/wb_extract.py "$DP_BIN" data/decrypted/content9_l1.bin
```

Inside IDA (Python console), in this order:

```python
import os; os.environ["DP_TOOLS"] = "/path/to/repo/tools"
exec(open(os.environ["DP_TOOLS"] + "/ida/batch.py").read()); run("cff", apply=True, budget=100)   # repeat until done
# deflat2.py / fold.py for leftovers and constant tables (resumable, state in DP_WORK)
exec(open(os.environ["DP_TOOLS"] + "/ida/apply_imports.py").read())
exec(open(os.environ["DP_TOOLS"] + "/ida/apply_strings.py").read())
exec(open(os.environ["DP_TOOLS"] + "/ida/apply_pending.py").read())
```

Or re-apply the finished deobfuscation directly from the log:

```python
import json, ida_bytes
for e in json.load(open(".../data/idb/patches.json")):
    ida_bytes.patch_dword(int(e["ea"], 16), int(e["new"], 16))   # values are big-endian words
```

## Notes

* Questions about behaviour (config layouts, branch conditions) should be
  answered by emulating the original bytes. The patched IDB is meant for
  reading; emulating patched code gave wrong config layouts once.
* The bootstrap only decrypts the string pool and ObjC names when all
  anti-emulation checks pass and the module appears in the dyld image list.
  Harnesses that skip any of this see the decoy data.
* IDA scripts are kept short and resumable. Running Hex-Rays on the largest
  functions (white-box, mbedTLS client) can block the IDA UI for a long time.
