# Revolut iOS — protection architecture overview

Unified map of the DexProtector protection on Revolut 10.139, tying together the
detailed reports. Binary of record: `ios_runtime.framework/ios_runtime`
(ARM64, `cryptid=0`, SHA-256 `dcf1ed…692f29`); host `Revolut` executable.

Companion reports: `RASP_FULL_REPORT.md` (RASP surface), `RASP_0x7146C.md`
(csops/sysctl core), `STRING_DECRYPTION_STATUS.md`, `HOST_INDICATORS.md`,
`API_SURFACE.md`, `EDGE_EXACT_WORKFLOW.md` + `VALIDATION.md` (CFF), `REPORT.md`.

---

## 1. Two-layer defense

| Layer | Where | What | Strings |
|---|---|---|---|
| **RASP engine** | `ios_runtime` (DexProtector runtime) | low-level detection via **direct syscalls**, code-signing/anti-debug, integrity; verdict aggregation + termination | **all encrypted / loader-gated** |
| **App/SDK checks** | host `Revolut` + statically-linked SDKs (Incode, Credolab, Incognia, Fourthline, Firebase App Check…) | high-level jailbreak/attestation with each SDK's **own plaintext denylist** | plaintext |

`ios_runtime` contributes **zero** plaintext security strings; the concrete
jailbreak paths/dylibs/URL-schemes live in the host (see `HOST_INDICATORS.md`).

## 2. RASP surface (ios_runtime) — 10 functions, 38 direct `SVC #0`

| syscall | # | sites | functions |
|---|--:|--:|---|
| `access` | 33 | 24 | `jb_access_path_scan_1/2` (0x87974/0x8AE18), fs-scans |
| `getfsstat64` | 347 | 3 | `jb_filesystem_scan_1/2` (0xE5C58/0xECBA8) |
| `stat64` | 338 | 3 | fs-scans |
| `sysctl` | 202 | 4 | `0x7146C`, `0x85D4C`, `0xEC690`, `0x11AA88` |
| `csops` | 169 | 2 | `rasp_csops_sysctl_core` (0x7146C) |
| `sysctlbyname` | 274 | 1 | `0x86C90` |
| `setpgid` | 82 | 1 | `0xE7A0C` |

Detection idiom (all sites): syscall number decoded into `X16` at runtime →
`SVC #0` → `CSET Wn,CS` (carry=error) → compared **for equality** against a
constant the obfuscator rebuilds per CFF state → drives a **state transition**,
not a branch. Categories: jailbreak filesystem/mount (`getfsstat64`), jailbreak
path existence (`access F_OK`), code-signing/anti-debug (`csops`), environment
integrity (`sysctl KERN_OSVERSION`, `sysctlbyname`, NAME2OID, `setpgid`). Full
table + per-function detail in `RASP_FULL_REPORT.md`.

## 3. Verdict → policy flow  (task #13, verified in IDB)

1. **Load time:** `InitFunc_2` (constructor) → `runtime_security_initializer`
   (0x2B2EC, 0x6258 B). Also re-armed via `__DATA,__interpose`: `_mmap` replacement
   `0x7130C` → `rasp_csops_sysctl_core` (0x7146C), so integrity runs on the
   page-mapping path.
2. **Accumulate:** each detector sets bits in the shared verdict global
   **`rasp_verdict_bitmask`** (was `dword_13FAE0`@`0x13FAE0`; jailbreak bit `0x4`)
   and writes per-check result codes; readers/writers: `sub_25780`, `sub_2640C`,
   `sub_28AD0`, `sub_2A728`, `runtime_security_initializer`.
3. **Fold + decide:** `runtime_security_initializer` reads the global
   (`LDR W8,[rasp_verdict_bitmask]; STR W8,[X19,#0x1A8]`) and folds all results; the
   CFF state machine reaches either the **clean terminal state 0x0F57DCC4 → `RET`**
   or the **detected terminal state 0x92716EB9 @`0x3153C`**.
4. **React:** the detected state does `LDR X0,[X22,#0x540]; BL dp_reaction_exit_family;
   UDF #0; BRK #1` — an **exit-family noreturn** (libSystem #88) with `UDF/BRK`
   anti-tamper backstop. Other reaction sites across the module use
   `dp_reaction_abort` (libSystem #107) and `dp_reaction_objc_exception_throw`
   (libobjc #206). So policy = **immediate controlled process termination on the
   CFF detected-state**, load-time and on the mmap path.

## 4. Anti-analysis stack

1. **Direct `SVC #0`** — the 38 syscalls bypass libc; no `csops`/`sysctl`/`access`
   import to hook. RASP surface *is* the syscall surface (0 SVC elsewhere).
2. **Runtime-decoded syscall numbers** — `X16` is never an immediate (defeats
   `MOV X16,#imm; SVC` scans). Recovered offline by emulation (`dp_syscall_recover.py`).
3. **Encrypted strings** — `decode_string_stage1`@`0x1104CC` is stage-1 only and
   emits a binary intermediate; the plaintext pre-transform is **loader-gated**
   (see §6). All 208 static records are decoy/intermediate.
4. **Encrypted IAT / runtime GOT** — 6 dyld-bound named imports + **242 hidden**
   imports (GOT `0x0` on disk, filled by a `dlsym` resolver `sub_8190`). Names
   blanked but **ordinals intact** ⇒ library-attributable (`static_iat/iat_stubs.csv`).
5. **Interpose hooks** — `_read`/`_pread`/`_mmap` (`__interpose`@`0x13D340`).
6. **Control-flow flattening** — 32-bit state machine; detection expressed as state
   transitions; `UDF #0`/`BRK #1` CFI traps on corrupted state.

## 5. Encrypted-IAT tamper reactions (task #11, ordinal-confirmed)

| Renamed | GOT | ordinal | library | sites | role |
|---|---|---|---|--:|---|
| `dp_errno_error` (`sub_124AAC`) | 0x134260 | 91 | libSystem | 51 | `__error()`/errno — **not** a reaction (corrects earlier note) |
| `dp_reaction_exit_family` (`sub_124AA0`) | 0x134258 | 88 | libSystem | 4 | exit-family noreturn (1 ptr arg) |
| `dp_reaction_abort` (`sub_124B24`) | 0x1342D0 | 107 | libSystem | 2 | abort-class (no args) |
| `dp_reaction_objc_exception_throw` (`sub_124F20`) | 0x134210 | 206 | libobjc | 1 | objc_exception_throw-class |

Names are loader-gated; identities are ordinal + noreturn + arg-shape inferences
(the `__error` one is essentially certain via the libc errno idiom).

## 6. String decryption — static ceiling (task #10)

Proven (`STRING_DECRYPTION_STATUS.md`): the real `decode_string_stage1` emulated
byte-for-byte = the reimplementation → genuine binary intermediate. The pre-transform
is entangled with the dyld loader: `InitFunc_0`→`sub_124B0C` (encrypted thunk),
and `sub_8190` resolves via `dlsym(RTLD_NEXT,<obf-name>)` + `fopen`/`fread` of an
obfuscated path + image-magic scan `0x100000CFEEDFACF`. ⇒ plaintext (jailbreak
paths, sysctl names, **242 import names**) is **not statically recoverable**; needs
runtime.

## 7. CFF deflattening (infrastructure, tasks earlier + #15)

- **198 / 208 edge-exact** (was 196; +`0xCDCC`+`0x10A208` via the additive
  residual finite-state selector, real-F5-confirmed & call/string-preserving),
  **10 localized**. Non-allowlisted functions byte-identical to the original.
- **`mba.verify()` is necessary but not sufficient** — it accepts microcode
  Hex-Rays refuses to structure: `0x3CF24` (no cfunc) and `0x7146C` (degenerate)
  pass verify but fail real F5, so they stay localized (allowlist gate). This is a
  Hex-Rays post-LOCOPT structuring limit, not a transform bug.
- The other 8 localized carry ≥1 `partial_map` (finite set with a non-state value)
  or `unknown_runtime` (cross-call) edge — genuinely runtime-dependent; not
  recoverable without guessing. See `EDGE_EXACT_WORKFLOW.md`.

## 8. Host indicators (task #12) — see `HOST_INDICATORS.md`

~101 unique jailbreak paths / 114 tokens, from several SDK denylists; modern
coverage: `/var/jb/*` (Dopamine/palera1n/XinaA15), TrollStore, roothide
(`systemhook.dylib`, `/basebin/jbinit`), Frida (`frida-server`, `LIBFRIDA_GADGET`,
`MSHook*`), URL schemes. Absent as host plaintext ⇒ done only by ios_runtime's
encrypted syscalls: `PT_DENY_ATTACH`, `csops`, `P_TRACED`, `task_for_pid`,
`DYLD_INSERT_LIBRARIES`, Frida thread-names.

## 9. ios_runtime API surface (task #14) — see `API_SURFACE.md`

**`ios_runtime` exposes NO callable API — it is a load-time-only protection
injection.** Evidence:
- **0 exports** (empty export trie; `LC_DYLD_INFO_ONLY export_size 0`,
  `nextdefsym 0`) — not even blanked exports.
- **0 host→ios_runtime bound symbols**: the host loads it via a hard
  `LC_LOAD_DYLIB` (`@executable_path/…/ios_runtime`, dylib ordinal 134/134) but
  binds **zero** symbols from it — linkage is presence-only.
- Its own imports: 13 dylibs, 248 undefined, **242 name-blanked**, only **6 real
  (all libSystem)**: `_dlopen`, `_dlsym`, `_malloc`, `_mmap`, `_pread`, `_read`
  (the dlopen/dlsym bootstrap + interpose originals); the 242 are self-resolved at
  runtime (§4.4).
- **4 interpose pairs** (not 3): `_read`, `_pread`, `_mmap`, **`_malloc`** — an
  allocator hook is a 4th target. (The `0x7130C` replacement that jumps into the
  RASP core is attributed to `_mmap` in `REPORT.md` vs `_malloc` by the raw
  bind-stream decode in `API_SURFACE.md`; one slot's pairing is unreconciled, but
  the RASP-arming interpose is confirmed either way.)

⇒ ios_runtime's entire externally-observable behavior is **8 load-time
constructors** (RASP battery + dynamic IAT resolution + content-decrypt bootstrap)
plus **4 interpose hooks**. No runtime service the host calls — protection is
fully automatic at load and on the hooked I/O/allocator paths.

## 10. Honest limits & the only-dynamic residue

Statically at ceiling. Runtime-only (by design, not for lack of effort): the
plaintext of every ios_runtime check parameter (`csops ops`, sysctl MIB bytes,
jailbreak path strings) and the names of the 242 hidden imports — all behind the
dyld loader. Dynamic plan: breakpoint the 38 SVC EAs (dump `X16`/`X0-X5`), tap
`decode_string_stage1`@`0x1104CC`, dump the filled GOT (`frida_dump_iat.js`), and
watch `rasp_verdict_bitmask` into `dp_reaction_exit_family` to observe the live
policy action.

## 11. New artifacts this pass
`dp_syscall_map.py`, `dp_syscall_recover.py`, `dp_decode_emulate.py`,
`dp_content0_unpack.py`, `rasp_workflow/*.json`, `RASP_FULL_REPORT.md`,
`STRING_DECRYPTION_STATUS.md`, `HOST_INDICATORS.md`, `API_SURFACE.md`.
IDB: renamed `rasp_verdict_bitmask`, `dp_reaction_exit_family`, `dp_reaction_abort`,
`dp_reaction_objc_exception_throw`, `dp_errno_error`; commented the aggregator,
reaction site, and RASP core.
