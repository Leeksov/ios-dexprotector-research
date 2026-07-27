# DexProtector iOS — RASP teardown & control-flow-flattening deflattener

Static reverse-engineering of a **DexProtector**-protected iOS runtime library
(ARM64): a reusable **Hex-Rays micro-code deflattener** for DexProtector's
control-flow flattening, plus a full **RASP / anti-tamper** teardown driven by
offline emulation.

<p>
<img alt="platform" src="https://img.shields.io/badge/target-iOS%20ARM64-black">
<img alt="ida" src="https://img.shields.io/badge/IDA-9.4%20%2F%20Hex--Rays-blue">
<img alt="type" src="https://img.shields.io/badge/scope-static%20RE-green">
<img alt="license" src="https://img.shields.io/badge/license-MIT%20(code)-lightgrey">
</p>

> ⚠️ **Research / educational.** No proprietary binary, IDB, or decompiled code is
> included or redistributed — only original tooling and analysis write-ups. See
> [DISCLAIMER](#-disclaimer).

---

## TL;DR

The target is a **load-time-only protection library** injected by DexProtector:
**0 exports, 0 host-bound symbols** — its entire job is to run **8 constructors**
and **4 interpose hooks** that arm a RASP battery, all behind control-flow
flattening, direct syscalls, encrypted strings, and a runtime-filled GOT.

Two deliverables:

| | What | Result |
|---|---|---|
| 🧰 **CFF deflattener** | IDA 9.4 / Hex-Rays microcode plugin that removes DexProtector's dispatcher at `MMAT_LOCOPT` | **198 / 208** functions deflattened **edge-exact** (proven state→case edges), remainder safely preserved — never guesses ambiguous control flow |
| 🔬 **RASP teardown** | full anti-tamper map recovered by offline Unicorn emulation | **10 functions / 38 direct `SVC #0`** syscalls recovered, classified, and traced to the termination policy |

---

## Key results

### RASP surface (10 functions, 38 direct syscalls)

Every syscall number is **decoded into `X16` at runtime** (never a `MOV #imm`), so
the numbers were recovered by offline emulation (`tools/dp_syscall_recover.py`):

| syscall | # | sites | role |
|---|--:|--:|---|
| `access` | 33 | 24 | jailbreak file/path existence (`F_OK`) |
| `getfsstat64` | 347 | 3 | jailbreak mount enumeration (`sizeof(statfs)=2168` stride) |
| `stat64` | 338 | 3 | jailbreak path stat |
| `sysctl` | 202 | 4 | anti-debug / `KERN_OSVERSION` integrity |
| `csops` | 169 | 2 | code-signing / debug status |
| `sysctlbyname` | 274 | 1 | environment integrity |
| `setpgid` | 82 | 1 | process-state probe |

**Detection idiom:** `SVC #0` → `CSET Wn, CS` (carry = error) → compared for
*equality* against a constant the obfuscator rebuilds per flattening state → drives
a **state transition, not a branch**. Verdicts accumulate into a shared bitmask
(`rasp_verdict_bitmask`, jailbreak bit `0x4`); the aggregator reaches a **detected
terminal state → `exit`/`abort`/`objc_exception_throw`** noreturn, backstopped by
`UDF #0`/`BRK #1`.

### Anti-analysis stack

direct `SVC` (libc-hook evasion) · runtime-decoded syscall numbers · encrypted
`__content0` strings (loader-gated) · encrypted IAT (242 hidden imports,
ordinal-attributed) · 4 interpose hooks (`_read`/`_pread`/`_mmap`/`_malloc`) ·
control-flow flattening with `UDF`/`BRK` CFI traps.

---

## Repository layout

```
cff-deflattener/      DexProtector CFF deflattener (IDA 9.4 / Hex-Rays plugin)
  dp_cff_optimizer.py   the plugin (hooks MMAT_LOCOPT, rewrites the dispatcher)
  dp_cff_core.py        assembly-level CFF analysis / state recovery
  drivers/              preflight, validation, and residual-probe drivers
tools/                offline RASP tooling (Unicorn + Capstone, no IDA needed)
  dp_syscall_recover.py   recover runtime-decoded syscall numbers + args
  dp_syscall_map.py       whole-binary direct-SVC census
  dp_decode_emulate.py    emulate the real stage-1 string decoder
  dp_content0_unpack.py   test the __content0 / key pre-transform
  static_string_extractor.py   static stage-1 record extractor
  frida/                dynamic taps (GOT dump, string trace) for the runtime residue
docs/                 analysis write-ups (see index below)
data/                 machine-readable outputs (syscall maps, CFF status)
```

## Documentation index

| Doc | Contents |
|---|---|
| [`docs/PROTECTION_OVERVIEW.md`](docs/PROTECTION_OVERVIEW.md) | **start here** — unified protection architecture |
| [`docs/RASP_FULL_REPORT.md`](docs/RASP_FULL_REPORT.md) | full RASP checks table + tamper-response path |
| [`docs/RASP_0x7146C.md`](docs/RASP_0x7146C.md) | the csops/sysctl core in detail |
| [`docs/STRING_DECRYPTION_STATUS.md`](docs/STRING_DECRYPTION_STATUS.md) | why plaintext strings are loader-gated (proven) |
| [`docs/API_SURFACE.md`](docs/API_SURFACE.md) | load-time-only verdict: 0 exports, 0 host binds |
| [`docs/HOST_INDICATORS.md`](docs/HOST_INDICATORS.md) | where the plaintext jailbreak indicators actually live |
| [`docs/EDGE_EXACT_WORKFLOW.md`](docs/EDGE_EXACT_WORKFLOW.md) · [`docs/VALIDATION.md`](docs/VALIDATION.md) | CFF deflattening method + validation |

---

## The CFF deflattener

DexProtector flattens functions into a 32-bit state machine dispatched from one
high-indegree block. The plugin runs before Hex-Rays structures the function
(`MMAT_LOCOPT`), proves each dispatcher edge's state value with a bounded
constant / finite-set resolver, and rewires proven edges directly to their case
blocks — **on microcode only; the Mach-O is never patched**.

- **Edge-exact by construction:** only state→case edges proven by the resolver are
  rewritten. Genuinely runtime-dependent edges are **preserved**, not guessed.
- **Validated:** admitted to full mode only after a disposable microcode preflight
  passes `mba.verify()`; real Hex-Rays F5 confirmed. `mba.verify()` is treated as
  *necessary but not sufficient* — promotion is gated on real F5, not preflight
  (see `EDGE_EXACT_WORKFLOW.md`).

Install: copy `dp_cff_optimizer.py` + `dp_cff_core.py` into `~/.idapro/plugins/`,
restart IDA, open pseudocode for a flattened function. Details in
[`cff-deflattener/README.md`](cff-deflattener/README.md).

## Offline RASP tooling

Runs directly on a Mach-O with Unicorn — **no device, no IDA** — reusing a proven
CFF-navigating emulation harness:

```bash
pip install unicorn capstone
python tools/dp_syscall_recover.py  <ios_runtime>  out/syscall_recovered.json
python tools/dp_syscall_map.py      <ios_runtime>  out/syscall_map.json          # (IDA variant)
python tools/dp_decode_emulate.py   <ios_runtime>  out/decode_emulate.json
```

`dp_syscall_recover.py` maps the image, stubs every `BL`/`BLR`, lazily maps pages,
drives the flattened functions with return policies, and logs `X16` + `X0–X5` at
each `SVC` — turning the "runtime-only" syscall numbers into static ground truth.

---

## Reproducing

- **CFF deflattener:** IDA Pro 9.4 with the Hex-Rays decompiler (ARM64).
- **Offline tools:** Python 3.11+, `unicorn`, `capstone` (`pip install -r requirements.txt`).
- The protected binary is **not** included — supply your own DexProtector-protected
  `ios_runtime` Mach-O.

---

## 🔒 Disclaimer

This repository contains **only original analysis and tooling** produced by static
reverse-engineering for **security-research and educational** purposes. It does
**not** include, redistribute, or derive from any proprietary binary, database, or
decompiled source of the analysed application or its vendor SDKs. The jailbreak /
anti-tamper indicators discussed are well-known, publicly-documented artifacts.
Use only on software you are authorized to analyze. No endorsement by, or
affiliation with, any vendor is implied.

## License

Code and tooling: **MIT** (see [`LICENSE`](LICENSE)). Documentation is provided
for research reference.
