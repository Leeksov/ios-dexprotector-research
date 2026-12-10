# Tooling & workflow

## Pipeline

Every tool takes its addresses from a build file written by the locator
(`tools/locate/locate.py`). The file for the analysed build is committed as
`data/build/20261106-202612031342.json`; for another build the locator
produces a new one (see [Porting to another build](#porting-to-another-build)).

```mermaid
flowchart TB
    BIN[("ios_runtime")] --> LOC["locate/locate.py<br/>build file: addresses, keys, names"]
    LOC -.->|build json| E1
    LOC -.->|build json| D1
    BIN --> I1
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
  dpbuild.py        build file loader (DP_BUILD, or the file whose sha256 matches the binary)
  pipeline.py       end-to-end static analysis of one build
  locate/           locator: Mach-O parser, AArch64 xref scanner, emulation, fingerprints
  ida/              run inside IDA (set DP_TOOLS=<repo>/tools when exec()'d)
  emu/              unicorn / Chomper harnesses (lite_emu.py loads DP_BIN directly)
  decrypt/          fully static decryptors
  whitebox/         white-box AES analysis + model
  netcfg/           runtime-config TLV builder
  bench/            Chomper test bench
  telemetry/        telemetry capture, decoder, nanopb descriptor extraction
  audit/            coverage audit (coverage/) and string-less pattern scan (patterns/)
  checks/           documentation checks
data/
  build/            build files (located addresses), reference names and signatures
  decrypted/        plaintext virtual sections
  maps/             GOT map, strings, ObjC names, SVC table, WB keys/matrix, cfstrings
  idb/              IDB patch log, reverted patches, rename list
  audit/            coverage-audit inputs: library ranges, manual classification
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
python3 tools/pipeline.py "$DP_BIN" --app "$DP_APP" --out work/run     # all steps below, plus a summary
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
exec(open(os.environ["DP_TOOLS"] + "/ida/apply_names.py").read())     # names from the build file
```

Or re-apply the finished deobfuscation directly from the log:

```python
import json, ida_bytes
for e in json.load(open(".../data/idb/patches.json")):
    ida_bytes.patch_dword(int(e["ea"], 16), int(e["new"], 16))   # values are big-endian words
```

## Pipeline usage

```bash
python3 tools/pipeline.py <ios_runtime> [--app App.app] [--out DIR] [--wb] [--no-emu] [--check DATA_DIR]
```

| Step | Tool | Output (under `--out`, default `$DP_WORK/pipeline/<sha256[:12]>`) |
|---|---|---|
| locate | `locate/locate.py` | `build/<sha256>.json` (also copied to `$DP_WORK/build/`, where `dpbuild` finds it) |
| bootstrap | `emu/emu_boot.py` | `maps/got_map.json`, `reports/boot.json` (+ decrypted section dumps) |
| decrypt | `decrypt/static_decrypt.py` | `decrypted/content*.{bin,txt}`, `maps/strings.tsv`, `maps/wb_unwrapped_keys.txt` |
| ObjC names | `decrypt/objc_names.py` | `maps/objc_names.json` |
| white-box (`--wb`, several minutes) | `whitebox/wb_extract.py` | `maps/wb_keys.json`, `maps/wb_input_matrix_M.txt` |
| bundle HMAC (`--app`) | `decrypt/verify_blob23.py` | `reports/blob23.txt` |
| summary | | `summary.md`, `summary.json` |

The output tree mirrors `data/`. For the analysed build the pipeline compares
every produced file with `data/` (`--check` selects another directory) and
lists the result in the summary. On build `20261106-202612031342` all
decrypted sections, `got_map.json`, `objc_names.json`, `wb_unwrapped_keys.txt`,
`wb_keys.json` and `wb_input_matrix_M.txt` are identical to the committed
files. `strings.tsv` differs in two ways: the function column carries the
current function names (the committed file was exported from the IDB before
most functions were named), and the call site `0x32cd4`, a `CSEL` between two
pool blobs that the IDB export left unresolved, is decrypted. With the IDB
export as input (`static_decrypt.py --sites data/maps/strsites.json`) the
committed file is reproduced byte for byte.

## Porting to another build

```bash
python3 tools/locate/locate.py <ios_runtime> -o work/build/<sha256>.json
python3 tools/locate/selftest.py <ios_runtime>          # checks below
```

The locator never uses an address of a known build. Every value is derived
from an anchor that survives recompilation, control-flow flattening and
constant encoding, and is accepted only after a check:

| Value | Anchor | Check |
|---|---|---|
| sections, GOT, constructors, binds, rebases | Mach-O load commands, `__mod_init_func`, dyld opcodes; sections looked up by the name hash `h*31+c` | |
| virtual sections, CTR nonce | table at the start of `__DATA0,__content0`, nonce at `+4` | |
| function starts | BL targets, rebased code pointers, address-taken code after a terminator or at a prologue | |
| `hook_malloc`, `hook_read`, `hook_pread`, `hook_mmap` | `__interpose` replacement whose original slot dyld binds to the symbol | |
| `dp_bootstrap_lazy_init`, `g_bootstrap_done` | only internal BL target and the byte global tested in `hook_malloc` | |
| exclusive-monitor probe | `LDAXR`, `STR`, `STLXR` on one base register inside the bootstrap; the hook goes on the next instruction and sets the `STLXR` status register | unique match |
| HKDF salt, info bytes | `x1` of BL calls into `__DATA,__data`; info byte brute force | `__content10` / `__content9` GCM tags authenticate |
| import table, runtime GOT map | decrypted `__content10` records | emulated binder writes the same 247 slots |
| `dp_string_decrypt`, key table, call sites | function called most often with `x0` in the `__content2` pool; pool address taken inside it; `x0` at each BL (ADRP/ADD, MOV, CSEL tracking) | |
| WB-1, table pointer | BL target with `__data` inputs that loads a qword global | its output decrypts the `__content7` hex names to identifiers |
| white-box inputs | `x1` of the WB-1 call sites | ObjC key: names decrypt; config key: `__content11` parses as TLV with a zero counter tail; pool key: string sites decrypt to text; Dart snapshot: WB-1 caller whose address a constructor takes |
| WB-2, JWE blob | largest function, called with a `__data` blob in `x0`; length to the next referenced `__data` item | KWP round trips in `wb_extract.py` |
| bundle HMAC info byte | info byte brute force | own `__text` HMAC is an entry of config tag `0x23` |
| `dp_decrypt_section` | emulated bootstrap at a non-zero slide: callee entered with `x1` = `__content10+4`, `x2` = `__content10+16` | |
| `dp_load_runtime_config`, `dp_parse_config_tlv`, `g_runtime_config` | sole user of the config input; its callee that receives a `__DATA` address in `x2` | |
| ObjC methods (`-[Class sel]`) | class and category method lists, names decrypted from `__content7/8` | |
| other named functions and globals | fingerprints against `data/build/<id>.sigs.json` | mutual best match with a score gap |

Fingerprints (`tools/locate/sigs.py`) describe a function by the plaintext
strings it decrypts, the selectors and imports it uses, calls into
structurally located functions, its raw `SVC` count, and the matched
identities of its callees and callers. Matching iterates a mutual-best
weighted Jaccard score with call-graph propagation. A global is matched by
the set of matched functions that reference its address, with the rank
among each function's data references as a tie-break.

```mermaid
flowchart LR
    M["Mach-O structure"] --> S["AArch64 scan<br/>functions, BL args, ADRP refs"]
    S --> K["salt + info bytes<br/>(GCM tag check)"]
    K --> W["white-box routine + inputs<br/>(name / TLV / string checks)"]
    W --> D["strings, ObjC names, config"]
    D --> F["fingerprints<br/>named functions and globals"]
    S --> E["bootstrap emulation<br/>section decryptor, GOT map"]
    F --> J[("build json")]
    E --> J
```

`selftest.py` checks four properties on a binary:

| Check | Result on build `20261106-202612031342` |
|---|---|
| output identical for emulation slides `0x100000000` and `0x2340000000` | identical |
| no integer literal in `tools/locate/*.py` equals a located address | none |
| located names and string sites equal the committed build file | 309/309 names, 384/384 sites |
| fingerprint matching with 0 / 20 / 40 / 60 % of tokens and call edges removed | precision 1.000 / 0.992 / 0.996 / 0.945, recall 0.993 / 0.895 / 0.819 / 0.560 |

Two of the 277 reference names are not matched even without degradation
(`rasp_memsig_match_ldr_literal_br_trampoline`,
`rasp_memsig_match_nzcv_save_restore_thunk`: tiny leaf functions without
strings, imports or unique neighbours). Tools look names up through
`dpbuild`; a name that the locator could not carry over raises a `KeyError`
that names the missing symbol, and the bench skips detectors that are not
located.

Limits:

* The white-box table layout (`wb_extract.py` round offsets) and the
  runtime-config field offsets are those of this protector version.
* The IDB patch log (`data/idb/patches.json`) and the `patched=True` mode of
  `emu/lite_emu.py` only apply to the analysed build.
* A new build needs a decrypted (`cryptid 0`) binary like the analysed one.


### Validation on a second build

The pipeline was run without any manual configuration on a different app and a
newer protector build:

| | Reference build | Second build |
|---|---|---|
| App | Revolut 10.159 (33817) | Durak Online (`com.rstgames.durak`) 1.11.12 (79) |
| Protector build | `20261106-202612031342` | `20261202-202612031548` |
| `ios_runtime` SHA-256 | `f5609545…f7ee380` | `d2a799ee…7238f934` |
| `ios_runtime` UUID | `4D443FA6-…-9B6A106357AB` | `FDC94EDA-6D6D-3CB6-BAAF-E78F2344182B` |
| Functions | 2 111 | 1 437 found by the locator |
| Runtime GOT slots | 247 | 258 (emulated binding agrees on all) |
| String call sites | 384 | 400 |
| ObjC names (`__content7`) | 332 | 332 |
| Named functions carried over | reference | 245 / 277 |
| Detector entry points located | reference | 36 |
| White-box AES-256 key | `d7b5297d…f5f5aec0` | `2c1ceba2…fff3da36` (different) |
| Bundle HMAC set (tag `0x23`) | 18 / 18 | 44 / 44 (8 duplicates: frameworks with an empty `__text`) |
| Run time | 13 s (3 min with `--wb`) | 14 s (3 min 19 s with `--wb`) |

Observations from the second build:

* Every step (locate, bootstrap emulation, section and string decryption, ObjC
  names, white-box key extraction, bundle HMAC) succeeded with values found by
  the locator alone.
* The white-box key differs per build, so the tables and key must be extracted
  for each app; the table layout and the attack are unchanged.
* The virtual-section layout, HKDF info bytes (`0x44`, `0x57`, `0x58`), the
  exclusive-monitor probe and the config TLV format are unchanged.
* The config differs: the jailbreak battery (tag `0x08`) and the iOS 16
  developer-mode reaction (tag `0x09`) are off, tag `0x03` is on, and tag `0x25`
  lists a single protected file.

The located values for this build are in
[`data/build/20261202-202612031548.json`](../data/build/20261202-202612031548.json).

## Verification scripts

Each number in the write-up that comes from an analysis run can be reproduced with
one of the scripts below. They read paths from `tools/dpenv.py` (`DP_BIN`, `DP_WORK`)
and addresses from the build file (`tools/dpbuild.py`); output goes to `$DP_WORK`.
Scripts with `--check` compare their result with the document and exit non-zero on a
difference.

| Script | Checks | Claims |
|---|---|---|
| `audit/coverage/ida_functions.py` (IDA) | exports every IDB function with code / data references, system instructions and imports; resumable, rerun until `state.json` says done | [12](12-coverage.md) section 1 |
| `audit/coverage/dataptrs.py` | function pointers in `__DATA` from the rebase opcodes, grouped by the table that references them | 192 data pointers |
| `audit/coverage/reach.py` | reachability from constructors, `__interpose` and ObjC method IMPs over direct, address-taken and table edges | 1 148 reachable |
| `audit/coverage/report.py --check docs/12-coverage.md` | stubs, separators, library split, protector functions, SVC functions, inventory lookup in `docs/` | 2 111 / 223 / 651 / 1 148 / 89 / 814 / 334 |
| `audit/patterns/funcs.py` | function list without IDA (`LC_FUNCTION_STARTS`, else the locator's scanner; `--ida` takes the IDA export) | |
| `audit/patterns/scan.py` | capstone pass over original and patched `__text`: system instructions, Mach traps, exclusive-monitor probes, constants, decoded compares | [12](12-coverage.md) section 2 |
| `emu/config_map.py --check docs/07-config.md` | emulates `dp_parse_config_tlv` on the original bytes and diffs the cfg struct per tag | tag table in [07](07-config.md) |
| `telemetry/pb_extract.py` | finds the nanopb `pb_msgdesc_t` descriptors in `__DATA,__const` | 24 messages |
| `telemetry/pbdesc.py --check` | decodes the descriptors and compares field numbers, labels, widths and submessage types with `dexprotector_telemetry.proto` | [15](15-telemetry-format.md) schema |
| `ida/audit_heads.py` (IDA) | every flattening head patch overwrote a dispatcher-head instruction, is applied, and matches the original byte | [04](04-obfuscation.md) |
| `bench/matrix.py`, `bench/entry_table.py` | rebuild both tables of `data/bench/results_network.md` from the runs of `bench/runnet.sh` | [08](08-network-module.md) |
| `checks/check_docs.py` | Mermaid blocks render, relative links and anchors resolve, style rules (no emoji, em dashes, Cyrillic, local paths) | all docs |

```bash
export DP_BIN=/path/to/ios_runtime DP_WORK=work
# coverage (after ida_functions.py has written $DP_WORK/audit/coverage/funcs/)
python3 tools/audit/coverage/dataptrs.py
python3 tools/audit/coverage/reach.py
python3 tools/audit/coverage/report.py --check docs/12-coverage.md
# pattern scan, config map, telemetry schema
python3 tools/audit/patterns/scan.py
python3 tools/emu/config_map.py --check docs/07-config.md
python3 tools/telemetry/pb_extract.py && python3 tools/telemetry/pbdesc.py --check -q
# docs (mermaid-cli from --mmdc, $MMDC, PATH or npx)
python3 tools/checks/check_docs.py
```

Inside IDA:

```python
import os; os.environ["DP_TOOLS"] = "/path/to/repo/tools"
exec(open(os.environ["DP_TOOLS"] + "/audit/coverage/ida_functions.py").read())   # repeat until done
exec(open(os.environ["DP_TOOLS"] + "/ida/audit_heads.py").read())
```

Results on build `20261106-202612031342`:

| Script | Result |
|---|---|
| `ida_functions.py` | run on a new IDA 9.5 database of the binary (auto-analysis, then the patch log applied as in [Setup](#setup)): 2 111 functions, the same as the working database |
| `report.py --check` | all counts of [12](12-coverage.md) section 1 match, including 40 `SVC` sites; every function of class CHECK is named in [05](05-detections.md) |
| `scan.py` | original and patched bytes give the same counts: 40 `SVC` in 12 functions, `MRS` / `MSR` / `ISB` in 2 functions, 5 `LDAXR` with 1 exclusive-monitor probe, 608 `BRK` / 608 `UDF` / 0 `HLT`, no Mach traps, no Mach-O magic immediates; on the patched bytes the decoded Mach-O compares are in `rasp_check_main_exe_cryptid` and `dp_rebind_image`, the instruction-byte compares in `rasp_check_avcapture_imp_inline_hook` and `rasp_check_code_integrity` |
| `config_map.py --check` | 35 tags, cfg offsets equal to [07](07-config.md) |
| `pbdesc.py --check` | 24 descriptors, 24 messages, no difference to the schema |
| `audit_heads.py` | 121 head patches (7 reverted ones skipped): 115 replaced the state `LDR W`, 6 the `SUB Xn, X29, #k` that addresses the state slot; all applied, all equal to the original bytes in the log, all keep a reachable predecessor |
| `entry_table.py` | reproduces the second table of `data/bench/results_network.md` from the stored runs |

## Notes

* Questions about behaviour (config layouts, branch conditions) should be
  answered by emulating the original bytes. The patched IDB is meant for
  reading; emulating patched code gave wrong config layouts once.
* The bootstrap only decrypts the string pool and ObjC names when all
  anti-emulation checks pass and the module appears in the dyld image list.
  Harnesses that skip any of this see the decoy data.
* IDA scripts are kept short and resumable. Running Hex-Rays on the largest
  functions (white-box, mbedTLS client) can block the IDA UI for a long time.
