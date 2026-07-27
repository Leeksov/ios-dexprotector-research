# RASP core `rasp_csops_sysctl_core` @ 0x7146C

> **SUPERSEDED / CORRECTED — see `RASP_FULL_REPORT.md`.** The workflow verified
> the full 10-function RASP surface in the live IDB and corrected two claims made
> below: (1) **`sub_124AAC` is `__error()`/`&errno`** (libc errno plumbing called
> on every syscall error path), **NOT the tamper handler.** The real reactions are
> distinct noreturn hidden imports — `0x124B24`(≈abort), `0x124AA0`(exit-family),
> `0x124F20`(≈objc_exception_throw) — each backstopped by `UDF #0`/`BRK #1`; the
> RASP verdict accumulates into global `dword_13FAE0` (jailbreak bit `0x4`) and is
> folded by `runtime_security_initializer`. (2) The per-site number mapping here is
> medium-confidence: the set {csops 169, csops 169, sysctl 202} is firm, but which
> SVC site is which differs between emulation and static fingerprinting.

Binary: `ios_runtime` (Revolut 10.139), ARM64. Analysis basis: deflattened
decompile (`analysis/ida_plugin/edge_exact_workflow/live_f5_flippers/0x7146C.c`,
172 KB / 5457 lines, all 36 callees + 57 call names preserved) plus IDA
disassembly of the three syscall sites.

## Summary

`0x7146C` is the code-signing / anti-debug RASP core. It performs **three direct
kernel syscalls via `SVC #0`** (bypassing the libc wrappers so `csops`/`__sysctl`
cannot be hooked at the symbol level), checks each result, and on mismatch routes
to a runtime-resolved (encrypted-IAT) handler. It is invoked from
**`interpose_mmap`** (an mmap interposition hook, 0x7141C) and `sub_711E0`
(0x711E0), i.e. RASP is armed through function interposition and runs on the
mmap path. It is also referenced from a data/function-pointer table at 0x75C58.

Defense-in-depth observed in this one function:
- **Direct syscalls** (`SVC #0`, number in X16 loaded from the decoded state
  context) — evades `csops`/`sysctl` API hooking.
- **Encrypted strings** — 10 calls to `decode_string_stage1` (0x1104CC) reading
  the table `enc_record_B498A9` at offsets {base, 231, 268, 305, 317, 332}.
- **Encrypted imports** — the mismatch handler `sub_124AAC` is a thunk that
  statically reads `JUMPOUT(0)` (runtime-resolved IAT slot; 52 call sites).
- **Control-flow flattening** — DexProtector state machine (this is why 0x7146C
  is one of the residual functions; kept localized, see EDGE_EXACT_WORKFLOW.md).

## Checks table

| # | SVC EA | syscall (X16) | category | args (loaded from decoded ctx `[X19,#…]`) | result handling |
|---|--------|---------------|----------|-------------------------------------------|-----------------|
| 1 | `0x79950` | **169 `csops`** | code-signing / debug status | X0=pid `[+0x3E0]`, X1=ops `[+0x408]`, X2=useraddr `[+0x3E8]`, X3=usersize `[+0x3F0]` (+W5 `[+0x42F]`, X4 `[+0x420]`) | `CSET W8,CS` (carry=syscall error) → compared to a decoded expected value → `B.NE` into dispatcher |
| 2 | `0x79AF8` | **169 `csops`** | code-signing / process | X0=pid `[+0x578]`, X1=ops `[+0x590]`, X2=useraddr `[+0x560]`, X3=usersize `[+0x598]` | `CSET W8,CS`; on mismatch → `sub_124AAC` (encrypted-import handler) |
| 3 | `0x7B184` | **202 `__sysctl`** | anti-debug / process integrity | X0=name/MIB `[+0x4F8]`, X1=namelen `[+0x510]`, X2=oldp `[+0x4E0]`, X3=oldlenp/W3 `[+0x51F]` | `CSET W8,CS` → compared → branch |

All three follow the same shape: build args from the runtime-decoded context,
`SVC #0`, capture the carry flag (XNU sets carry on syscall error), compare the
carry/return against a value the flattened decoder produced, and branch. A wrong
result (hooked/emulated syscall, attached debugger, patched signature) diverges
from the expected value and drives the tamper path.

## Semantics (standard iOS meaning of these syscalls)

- **`csops(pid, ops, useraddr, usersize)`** — the canonical iOS code-signing /
  anti-debug probe. With `ops = CS_OPS_STATUS` it returns the process code-signing
  status word; RASP typically inspects `CS_VALID` (0x1, signature intact),
  `CS_DEBUGGED` (0x10000000, being/was debugged), `CS_GET_TASK_ALLOW` (0x4,
  debuggable/dev build), `CS_PLATFORM_BINARY` (Apple binary). Two calls suggest
  self + a second target/op (e.g. status then a stricter query).
- **`__sysctl(name, namelen, …)`** — with a small `KERN_PROC`/`KERN_PROC_PID` MIB
  this is the textbook anti-debug read of `kinfo_proc.kp_proc.p_flag & P_TRACED`
  (0x800). It can alternatively read a `kern.*`/`hw.*` value for environment
  integrity.

## What is statically pinned vs. what needs runtime recovery

**Pinned (this report):** the three syscall sites and numbers (169/169/202), the
register/argument layout, the carry-flag verification pattern, the mmap-interpose
trigger, the encrypted-string and encrypted-import usage.

**Not statically pinned (decoded at runtime through the flattened state machine):**
- the exact `csops` `ops` value(s) and which status bits are tested;
- the exact `sysctl` MIB (KERN_PROC_PID vs. a `kern.*`/`hw.*` name) and the byte
  it compares;
- the decrypted `decode_string_stage1` payloads (check parameters);
- the tamper **policy action** (`sub_124AAC` → `JUMPOUT(0)`, an encrypted IAT slot).

## Recommended next steps to complete the semantics

1. **Unicorn micro-emulation** of 0x7146C up to each `SVC` (reuse
   `analysis/scripts/static_string_extractor.py` machinery): stop at each SVC and
   dump X0–X3/X16 to read the real `ops` / MIB / buffers.
2. **Encrypted-IAT resolver** recovery: map `sub_124AAC`'s slot (and the other
   `JUMPOUT(0)` thunks) to targets to name the tamper response (abort / corrupt /
   flag).
3. **decode_string_stage1** offline decode of the six `enc_record_B498A9`
   records used here to read the check parameters.
4. Sweep sibling RASP functions (jailbreak filesystem probes, dyld image checks)
   — 0x7146C is the csops/sysctl core, not the whole RASP surface.
