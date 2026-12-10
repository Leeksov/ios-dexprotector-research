# Coverage audit

Two independent audits were run to check that the inventory is complete.

## 1. Reachability

```mermaid
flowchart TB
    EP["entry points"] --> G["call graph<br/>direct BL + resolved indirect"]
    EP1["10 constructors"] --> EP
    EP2["4 __interpose hooks"] --> EP
    EP3["53 ObjC methods + runtime classes"] --> EP
    EP4["dyld / dispatch / timer / notification /<br/>pthread / fishhook callbacks"] --> EP
    EP5["193 function pointers in data<br/>(incl. matcher table off_1B4918)"] --> EP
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

* The call lists of the three schedulers match the inventory.
* All 40 raw syscalls sit in 12 inventoried functions.
* `__text` has no undefined bytes; decrypted sections contain data, not code.
* Not imported, not resolved via `dlsym`: `ptrace`, `getenv`, `getppid`,
  `isatty`, `UIDevice`, `UIPasteboard`, `canOpenURL`, `SecTask`/`SecCode`,
  `mach_absolute_time`.

## 2. String-less pattern scan

Whole `__text` disassembled twice (original and with deobfuscation patches), with identical counts.

| Pattern | Hits | Verdict |
|---|---|---|
| `MRS` / `MSR` / `ISB` | 2 | `CNTPCT_EL0` in `rasp_timestamp` (JB-15) and NZCV save in mbedTLS bignum |
| `SVC` | 40 | all known; no Mach traps (negative `x16`) |
| exclusive-monitor probes | 1 | the bootstrap one; 4 other `LDAXR` are plain atomics |
| `BRK` / `UDF` / `HLT` | 608 / 608 / 0 | `udf #0; brk #1` padding |
| Mach-O / code-signature magics | 0 immediates | compared encoded `((x ^ K1) + K2) == C`; decoding only finds cryptid + a rebinding helper |
| instruction-encoding compares | 1 function | AVCapture inline-hook check; matcher table has exactly 2 entries |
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

