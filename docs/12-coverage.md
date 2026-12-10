# Coverage audit

Two independent audits were run to check that the inventory is complete. Both
are reproducible with the scripts in `tools/audit/` (see
[Verification scripts](13-tooling-and-workflow.md#verification-scripts)).

## 1. Reachability

```mermaid
flowchart TB
    EP["entry points"] --> G["call graph<br/>direct BL + resolved indirect"]
    EP1["10 constructors"] --> EP
    EP2["4 __interpose hooks"] --> EP
    EP3["53 ObjC methods + runtime classes"] --> EP
    EP4["dyld / dispatch / timer / notification /<br/>pthread / fishhook callbacks"] --> EP
    EP5["192 function pointers in data<br/>(incl. matcher table off_1B4918)"] --> EP
    G --> R["1 148 reachable functions"]
    R --> LIB["814 library<br/>mbedTLS 468 · Licel Alice SDK 328 ·<br/>libc-like 12 · compiler-rt 4 · white-box 2"]
    R --> OWN["334 protector functions<br/>opened one by one"]
    OWN --> CHK["42 checks, all in the inventory"]
    OWN --> PL["plumbing / reporting, no checks"]
```

| | Count |
|---|---|
| functions in the IDB | 2 111 |
| import stubs | 223 |
| `BRK #1` separators | 651 |
| reachable | 1 148 |
| unreachable | 89 (88 in mbedTLS, 1 SDK fragment; no dormant detectors) |

Reproduce: export the IDB functions with `tools/audit/coverage/ida_functions.py`
(inside IDA), then run `dataptrs.py`, `reach.py` and `report.py --check
docs/12-coverage.md` from `tools/audit/coverage/`. The manual classification of
unnamed helpers is `data/audit/coverage_classes.json`, the library ranges are
`data/audit/library_ranges.json`.

* The call lists of the three schedulers match the inventory.
* All 40 raw syscalls sit in 12 inventoried functions.
* `__text` has no undefined bytes; decrypted sections contain data, not code.
* IDA also shows a code pointer at `0x1B4B98` (`sub_8000`). It is the size field
  `0x8000` of a {pointer, size} pair, not a rebased pointer, and is not counted.
* Not imported, not resolved via `dlsym`: `ptrace`, `getenv`, `getppid`,
  `isatty`, `UIDevice`, `UIPasteboard`, `canOpenURL`, `SecTask`/`SecCode`,
  `mach_absolute_time`.

## 2. String-less pattern scan

Whole `__text` disassembled twice (original and with deobfuscation patches), with identical counts
of system instructions and constants. Encoded and instruction-byte compares are read on the
patched bytes, where the flattening no longer splits them.
Reproduce with `python3 tools/audit/patterns/scan.py` (no IDA needed).

| Pattern | Hits | Verdict |
|---|---|---|
| `MRS` / `MSR` / `ISB` | 2 functions (4 instructions) | `CNTPCT_EL0` in `rasp_timestamp` (JB-15) and NZCV save in mbedTLS bignum |
| `SVC` | 40 | all known; no Mach traps (negative `x16`) |
| exclusive-monitor probes | 1 | the bootstrap one; 4 other `LDAXR` are plain atomics |
| `BRK` / `UDF` / `HLT` | 608 / 608 / 0 | `udf #0; brk #1` padding |
| Mach-O / code-signature magics | 0 immediates | compared encoded `((x ^ K1) + K2) == C`; decoding only finds cryptid + a rebinding helper |
| instruction-encoding compares | 2 functions | AVCapture inline-hook check (E11) and the `dladdr` / `exit` / `task_info` prologue check (INT-01); matcher table has exactly 2 entries |
| hash constants | - | mbedTLS + Adler-32 for resources; no CRC32/xxHash/Murmur |
| timing / threads / signals / exception ports | - | nothing new |

## Residual blind spots

* An indirect call through a pointer computed at runtime can't be proven absent;
  all such calls are inside inventoried functions.
* Constants assembled byte-by-byte from many loads (~7 000 sites) are invisible
  to the pattern scanner; the reachability audit covers them functionally.
* The host app does not reference `RtcStatus`, `getJWT:`, `agree.dxp` or the
  telemetry files (see [14-host-integration.md](14-host-integration.md)).
* Nothing was run on a physical device.

