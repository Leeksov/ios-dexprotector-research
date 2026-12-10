# DexProtector iOS runtime: reverse engineering

Reverse engineering of `ios_runtime.framework`, the iOS runtime component of
DexProtector (Licel), build `20261106-202612031342`, as shipped in the Revolut
iOS app 10.159 (see [Target](#target)). The repository contains the deobfuscation tooling, static
decryptors for every protected section, the extracted white-box AES key, a
complete inventory of the RASP checks, and an emulation bench that runs the
binary and triggers each check individually.

## Results

| Area | Result |
|---|---|
| Control-flow flattening | removed from all functions; no dispatcher left in the IDB |
| Constant obfuscation | 5 965 stack-table loads folded to immediates, 5 389 decode loops removed |
| Imports | 247 runtime-bound GOT slots recovered and typed with SDK prototypes |
| Crypto | HKDF(`__text`) / AES-128-GCM / white-box AES-256 / AES-128-CTR, reproduced offline |
| White-box AES | AES-256 key and input encoding matrix recovered by table-fault DFA |
| Strings, ObjC names | 384 string call sites and 348 ObjC names decrypted |
| Detections | 42 checks with addresses, indicators, event ids, gating and reactions |
| Test bench | 94 scenarios on Chomper; clean runs on iOS 14.2.1, 16.4 and 17.4 report nothing |
| Coverage | all 1 148 reachable functions classified; no check outside the inventory |
| Portability | locator + pipeline validated on a second app and newer protector build (`20261202`) with no manual configuration |

## Overview

```mermaid
flowchart TB
    M(["first malloc() in the process"]) -->|__interpose| B["dp_bootstrap_lazy_init<br/>anti-emulation, csops, own header"]
    B --> K1["HKDF-SHA256(salt, __text)"]
    K1 --> G["AES-128-GCM"]
    G --> IMP["__content10<br/>import table, 247 GOT slots"]
    G --> WBT["__content9<br/>white-box AES tables"]
    WBT --> WB{{"white-box AES-256"}}
    WB --> CTR["AES-128-CTR"]
    CTR --> POOL["__content1: string pool<br/>(replaces decoy __content2)"]
    CTR --> OBJC["__content7/8: ObjC names"]
    CTR --> CFG["__content11: runtime config"]
    B --> INIT["10 constructors"]
    CFG --> INIT
    INIT --> SCHED["startup, 0.1 s, 2 s"]
    SCHED --> DET["42 checks"]
    DET --> FL[("threat flags")]
    FL --> RE["block screen or container wipe"]
    FL --> TEL["telemetry to licelus.com"]
    FL --> API["RtcStatus API, getJWT:"]
```

## Target

All results come from one specific build. To reproduce them, use the same
build and check the hashes.

| | |
|---|---|
| App | Revolut (`com.revolut.revolut`) |
| Version | 10.159 (build 33817), App Store |
| Minimum iOS | 15.0 (built with Xcode 27.1, iPhoneOS 27.1 SDK) |
| Protector | DexProtector, `com.licel.dexprotector:20261106-202612031342` |
| Analysed file | `Revolut.app/Frameworks/ios_runtime.framework/ios_runtime` |

| File | Size | SHA-256 | UUID (arm64) |
|---|---|---|---|
| `Frameworks/ios_runtime.framework/ios_runtime` | 3 387 776 | `f5609545ee85e600407882e05e74a2bc03baa25036ff835af9f111c2af7ee380` | `4D443FA6-8521-38FA-A5D6-9B6A106357AB` |
| `Revolut` (main executable) | 281 836 912 | `19f2511fb9a8f9d01724faf2d4910c1bd76fc9c4500899c233dde233c85fa04c` | `2721D5B7-CF12-3246-88A7-8D65DDBCD4FE` |

The App Store binaries are FairPlay-encrypted. The analysis needs a decrypted
copy (`cryptid 0`), for example one dumped from a device you own with
`frida-ios-dump`, `bagbak` or a similar tool. The bundle HMAC check
([10](docs/10-integrity-blob.md)) can only be reproduced offline with decrypted
binaries, because it hashes the plaintext `__text` of every image in the bundle.

Other versions of the app ship other DexProtector builds; addresses, salts,
keys and table offsets in this repository will differ. `tools/locate/locate.py`
finds them in another build from structural anchors and cryptographic checks,
and `tools/pipeline.py` runs the whole static analysis on it (see
[13](docs/13-tooling-and-workflow.md#porting-to-another-build)).

## Main findings

- The bootstrap runs from a `malloc` interpose. dyld applies `__interpose`
  process-wide, so the first `malloc` call anywhere starts the protector's
  import binder before libobjc parses the image and before any constructor.
  See [02](docs/02-bootstrap.md).
- Level-1 keys are derived with HKDF-SHA256 from the image's own
  `__TEXT,__text`. Modifying the code breaks decryption of the import table,
  the white-box tables, the string pool, the ObjC names and the bundle HMAC key.
  See [03](docs/03-crypto.md).
- The string pool, `__objc_methname`, `__objc_classname` and `__cstring` on disk
  contain random letters. The real data is decrypted into place at runtime;
  running the string decryptor on the on-disk pool returns random bytes.
  See [04](docs/04-obfuscation.md).
- The bootstrap checks for real hardware with `LDAXR`, a plain `STR` to the same
  address, then `STLXR`. On a real CPU the store clears the exclusive monitor
  and `STLXR` fails; unicorn and QEMU report success and the bootstrap exits
  without decrypting anything. See [02](docs/02-bootstrap.md).
- The white-box is AES-256 in CBC mode with the IV taken from the tables and a
  128x128 GF(2) matrix applied to the input. See [09](docs/09-whitebox-aes.md).
- Reactions are a block screen with a QR-encoded error code or deletion of all
  files in the app container. A function pointer assembled one byte per
  dispatcher stage makes skipped stages crash. See [06](docs/06-reactions-and-telemetry.md).

## Detections

| Area | Checks | This build |
|---|---|---|
| Jailbreak | 14 paths and 8 directories via raw `access`; mounts (`/dev/md0`, non-APFS root, unsealed root, extra `/` mount); `/var/jb`; Dopamine jbserver XPC; `/private/preboot` layout; AMFI sysctl OID order; root-owned bundle; `bind(127.0.0.1:49152)`; `bootstrap_look_up` timing for `lh:` / `cy:` | on, code 797 (block screen) |
| Emulator / VM | preboot layout, L2 cache size, `isiOSAppOnMac`, `/Users/` home, no Metal device, `VPHONE600AP` / `vresearch1`, `apticket.der`, IOKit VirtIO / ParavirtGPU / vphone | on, code 754 |
| Developer mode | `developer_mode_status` via libc and raw syscall 274 | report only (blocks on iOS 16) |
| Debugger | `P_TRACED`, hardware breakpoints and watchpoints, `BRK` on the dyld notifier, `CS_DEBUGGED`, `get-task-allow` | always on, code 752, wipe |
| Hooks / injection | image loaded from a non-pthread thread, trampoline signatures in anonymous r-x memory, Dobby symbols, `exit()` prologue change, trampolines in `dladdr` / `exit` / `task_info` | on, codes 799 / 798 / 751 |
| Integrity | `cryptid == 0`, HMAC-SHA256 of each bundle image `__text`, Adler-32 of bundle resources | on, codes 773 / 750 |
| Camera | AVCapture method snapshot and inline-hook check, JPEG/ICC validation of captured photos | on (enforced on iOS 16) |
| Environment | IORegistry entry-ID statistics | report / 797 |
| Network | CT-verified TLS probe, SPKI pinning, proxy and VPN detection | off (not configured) |
| UI | custom keyboard block, screenshot and recording masking | off (not configured) |

Full inventory: [docs/05-detections.md](docs/05-detections.md).

## Layout

```
docs/       write-up, 13 chapters
tools/      locate/  ida/  emu/  decrypt/  whitebox/  netcfg/  bench/  telemetry/  audit/  checks/
data/       build files (located addresses, names, signatures), decrypted sections, maps (GOT, strings, ObjC, syscalls, white-box keys),
            IDB patch log, bench results, telemetry captures
legacy/     first iteration (Hex-Rays microcode deflattener, early helpers)
```

## Usage

```bash
python3 -m pip install -r requirements.txt
export DP_BIN=/path/to/ios_runtime.framework/ios_runtime
export DP_APP=/path/to/App.app
export DP_ROOTFS=/path/to/chomper/rootfs/ios

python3 tools/pipeline.py "$DP_BIN" --app "$DP_APP" --out work/run   # all static steps + summary.md
python3 tools/pipeline.py "$DP_BIN" --app "$DP_APP" --wb             # also extract the white-box key
python3 tools/locate/locate.py "$DP_BIN" -o work/build/build.json     # addresses of any build

python3 tools/decrypt/static_decrypt.py "$DP_BIN" work/out      # sections and strings
python3 tools/decrypt/objc_names.py     "$DP_BIN"               # ObjC names
python3 tools/decrypt/verify_blob23.py  "$DP_BIN" "$DP_APP"     # bundle HMAC set
python3 tools/whitebox/wb_extract.py    "$DP_BIN" data/decrypted/content9_l1.bin
python3 tools/bench/bench.py --scenario jb_var_jb -v
```

Each tool reads the build file that matches the binary's SHA-256: the
committed `data/build/20261106-202612031342.json` for the analysed build, or
one written by the locator or the pipeline into `$DP_WORK/build/`.
`DP_BUILD=<file>` overrides the choice.

The target binary and the IDA database are not included.

## Documentation

1. [Architecture](docs/01-architecture.md)
2. [Bootstrap and anti-emulation](docs/02-bootstrap.md)
3. [Crypto and virtual sections](docs/03-crypto.md)
4. [Obfuscation](docs/04-obfuscation.md)
5. [Detections](docs/05-detections.md)
6. [Reactions and telemetry](docs/06-reactions-and-telemetry.md)
7. [Runtime config](docs/07-config.md)
8. [Network module](docs/08-network-module.md)
9. [White-box AES](docs/09-whitebox-aes.md)
10. [Bundle integrity blob](docs/10-integrity-blob.md)
11. [Test bench](docs/11-test-bench.md)
12. [Coverage audit](docs/12-coverage.md)
13. [Tooling and workflow](docs/13-tooling-and-workflow.md)
14. [Host app integration](docs/14-host-integration.md)
15. [Telemetry format](docs/15-telemetry-format.md)

## Disclaimer

Independent security research for educational and defensive purposes. Not
affiliated with Licel or with the vendor of the analysed app. Code is under the
MIT license.
