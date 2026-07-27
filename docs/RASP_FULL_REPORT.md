# RASP / Anti-Tamper Architecture — `ios_runtime` (ARM64, DexProtector)

Binary: `Payload/Revolut.app/Frameworks/ios_runtime.framework/ios_runtime`
SHA-256: `dcf1ed042ee34c8074a0bf9afb0155654a12317cb0f9ebf4fa26a67895692f29`
Arch: ARM64 · Type: dynamic library · `cryptid=0` · IDA image base `0`
IDA instance: `xt3m` · Companion docs: `REPORT.md`, `RASP_0x7146C.md`, `IPA_REMAINDER_REPORT.md`

---

## 1. Executive summary

`ios_runtime` is the DexProtector-protected native RASP engine bundled with the Revolut iOS app. Its runtime self-defense is implemented as a battery of **10 hand-rolled functions** that talk to the XNU kernel through **direct `SVC #0` syscalls** rather than libc wrappers, so the checks cannot be neutralized by hooking `csops`/`sysctl`/`access` at the symbol level.

A whole-`__text` census (verified live in IDA) finds **exactly 38 `SVC #0` sites, and every one of them lives inside these 10 functions** — there is no other direct-syscall site anywhere in the module. (The project triage header rounds this to "39"; the ground-truth enumeration below is 38.) The 38 sites break down as:

| syscall | number | sites | issuing functions |
|---|---:|---:|---|
| `access` | 33 | 24 | `0x87974` (14), `0x8AE18` (8), `0xE5C58` (1), `0xECBA8` (1) |
| `getfsstat64` | 347 | 3 | `0xE5C58` (2), `0xECBA8` (1) |
| `stat64` | 338 | 3 | `0xE5C58` (1), `0xECBA8` (2) |
| `sysctl` | 202 | 4 | `0x7146C` (1), `0x85D4C` (1), `0xEC690` (1), `0x11AA88` (1) |
| `csops` | 169 | 2 | `0x7146C` (2) |
| `sysctlbyname` | 274 | 1 | `0x86C90` (1) |
| `setpgid` | 82 | 1 | `0xE7A0C` (1) |
| **total** | | **38** | **10 functions** |

Every site shares one detection idiom: the syscall number is **decoded into `X16` at runtime** from an obfuscated state table (never an immediate), the call is issued, and the very next instruction is **`CSET Wn, CS`** — capturing the XNU BSD carry/error flag (carry set = error/`errno` in `X0`; carry clear = success). That carry byte (and, for the scanners, the return value or an enumerated mount name) is compared against a constant the obfuscator rebuilds byte-by-byte on entry to every dispatcher state, and the compare result drives a **control-flow-flattening** state transition rather than a plain branch. Detected/clean is therefore *data*, folded into either a shared verdict global (`dword_13FAE0`) or the flattened context struct, and consumed later by a central aggregator (`runtime_security_initializer`, ~`0x30970`, 0x6258 bytes).

The functions cover the canonical iOS threat surface: **jailbreak filesystem/mount enumeration** (`getfsstat64`), **jailbreak path-existence probes** (`access(F_OK)` ×22), **code-signing/anti-debug** (`csops`), and **environment integrity** (`sysctl KERN_OSVERSION`, `sysctlbyname`, a `sysctl` NAME2OID resolver, and a `setpgid` process-state probe). RASP is *armed* through `__DATA,__interpose` hooks on `_read`/`_pread`/`_mmap` — the `_mmap` replacement `0x7130C` transfers straight into the csops/sysctl core `0x7146C`, so integrity checking runs on the page-mapping path.

The reaction primitives and the check parameters (exact `ops` selector, MIB bytes, and every jailbreak path string) are held behind **encrypted imports** and **runtime-decoded strings**. All 208 statically decoded string records classify `binary_or_decoy` (0 plaintext), so the concrete paths/names are **not statically recoverable** and require dynamic capture. What *is* pinned statically: the 10 functions, all 38 syscall sites and numbers, the carry-flag verification pattern, the interpose wiring, the shared verdict global, and the identity of the errno thunk (`sub_124AAC` = `__error()`). Overall confidence per function: **6 high, 3 medium, 1 low** (the low being the NAME2OID front-end `0xEC690`, whose resolved name is unrecoverable).

---

## 2. Master checks table

All addresses are IDA EAs (image base 0). "Policy" = the immediate in-function action; the *ultimate* response lives behind runtime-resolved thunks (see §5).

| EA | Name | Category | Syscalls (`SVC`@site) | Concrete target(s) | Detection logic | Policy action | Conf. |
|---|---|---|---|---|---|---|---|
| `0x7146C` | `rasp_csops_sysctl_core` | code-signing / anti-debug | `csops`(169) @`0x79950`,`0x79AF8`; `sysctl`(202) @`0x7B184` | csops `CS_OPS_STATUS?` of self (×2); `sysctl {CTL_KERN(1),KERN_OSVERSION(65)}` namelen=2, oldp=32B | `CSET W8,CS` after each SVC (`0x79954/0x79AFC/0x7B188`); carry compared for **equality** vs decoded const `v988[4]` (`0x7999C/0x7B498/0x7B1D0`); mismatch ⇒ detect branch. Retval also `STR`'d to state (`+0x430/+0x5A0/+0x520`) | Encrypted-IAT thunk `sub_124AAC` (`JUMPOUT(0)`) called w/ accumulator ptr; verdict folded into caller `result`. Callers `sub_711E0`@`0x712C8`, `interpose_mmap`@`0x7141C` | medium |
| `0x87974` | `jb_access_path_scan_1` | jailbreak-fs (path) | `access`(33)×14 (`0x87B70`–`0x8ACB0`) | 14 decoded `access(path,F_OK)` probe strings; records `enc_record_B49A3E`+67/99/135/173, `aIdhjgdimcpcxhq`, `aYvqcebbmhipcum`, `aEhikhlefwthurb`; lengths 16–61 | `CSET W8,CS`; `CMP X8,#0`(=`v115`); carry-clear (file present) ⇒ **DETECTED**; dispatcher CSEL `0x8AD0C` (keys `0xF0FA9441`/`0x490CF350`) | `dword_13FAE0 |= 4` (`ORR`@`0x890C0`,`STR`@`0x890CC`); tail gate `0x89934` `!=0` ⇒ chain `sub_12373C`→`sub_6565C`→`sub_124CB0` (enc-IAT) | high |
| `0x8AE18` | `jb_access_path_scan_2` | jailbreak-fs (path) | `access`(33)×8 (`0x8B014`–`0x8CB04`) | 8 contiguous records `0xB49CB1`(22),`..CCF`(24),`..CEF`(**45**),`..D24`(20),`..D40`(20),`..D5C`(16),`..D74`(14),`..D8A`(16); len-45 = `…/CydiaSubstrate.dylib` | `CSET`; `CMP v33,#0`(=`v161`); file-present ⇒ DETECTED. Terminal `0x8C8C0` `if(dword_13FAE0!=0)`→`0x8CBA4` | `dword_13FAE0 |= 0x4`; reaction `sub_12373C`(sel=50)@`0x8B6AC`, `sub_6565C`@`0x8B6C8`, `sub_124CB0`@`0x8B6D8`; `byte_B3FB9D` gates one arm | high |
| `0xE5C58` | `jb_filesystem_scan_1` | jailbreak-fs (mount+path) | `getfsstat64`(347) @`0xE7200`,`0xE6824`; `access`(33) @`0xE5F24`; `stat64`(338) @`0xE7864` | `getfsstat64(NULL,0,MNT_NOWAIT)` count → `getfsstat64(buf,count*2168,2)` fill (2168=`sizeof(struct statfs)`); walk `f_mntonname/f_mntfromname` vs 4 mount targets (`0xB49EDB`/8,`..EEB`/14,`..F01`/7,`..F10`/4); path probe = `0xB49F1C`/18 | Per SVC `CSET W8,CS`; `CMP X8,[X29,#var_73]` decoded byte; success(retval 0/present) folds via dispatcher CSEL `0xE79C4` (clean state `0x6CEFD957`) | Verdict → ctx `[X19,#0x34]` + enc-IAT `sub_124AAC`; **`UDF #0` CFI trap @`0xE7A04`**; returns W0 to aggregator `sub_E4640`@`0xE5704` | high |
| `0xECBA8` | `jb_filesystem_scan_2` | jailbreak-fs (mount+path) | `getfsstat64`(347) @`0xED130`; `stat64`(338) @`0xEDF78`,`0xEE764`; `access`(33) @`0xEE8B4` | `getfsstat64(NULL,0,MNT_NOWAIT)` count; 6 path fragments assembled via `strlen`/`strcpy`/`strchr` into alloca buffers; records `B49EDB`/8,`B49EEB`/14,`B49F01`/7,`B49F10`/4,`B49F1C`/18,`B4A143`/26 | `CSET Wn,CS`; syscall **return values** (mount count `[X19,#0xE4]`, stat ret) masked & compared vs decoded consts; CSEL picks next state. Compares `0xED398`/`0xEDF34`/`0xEE590`/`0xED180` | Boolean verdict `[X19,#0x30]`(=1 det/0 clean)→`[X19,#0x34]`; **probe only**, returns void to `runtime_security_initializer`@`0x30970`. Thunks `sub_124AAC`(`__error`×4),`sub_125070` | high |
| `0x85D4C` | `rasp_sysctl_kern_osversion` | environment integrity | `sysctl`(202) @`0x85F48` | `sysctl {CTL_KERN(1),KERN_OSVERSION(65)}` namelen=2 (qword `0x4100000001`); oldp=32B bzeroed by `sub_124DD0`@`0x85EBC`; probe = `OSVERSION[0]` vs `0x32`('2') | Carry vs `v48=0`; on success `v11=(oldp[0] < '2')`@`0x862B0`; return **-1**(fail)/**1**(anomaly: empty/hooked or old iOS)/**0**(clean) | No local kill; returns status to aggregator `0x7146C`. In-fn **`__udf(0)` @`0x86324`** CFI trap. `sub_124DD0`(bzero),`sub_124AAC`(errno) | high |
| `0x86C90` | `rasp_sysctlbyname_check` | environment integrity | `sysctlbyname`(274) @`0x87058` (`SVC #0x80`, X16=274) | Decoded name `0xB49A51` len40 (**unrecovered**); 4-byte int output. Candidate: boolean security/MAC-enforcement sysctl | `CSET W8,CS`; carry+errno discriminator → 16-bit code {success&out==1⇒3; success&out!=1⇒0; `ENOENT`(2)⇒1; `EPERM`(1)⇒`0x9AE6`; else 0} | Deferred; caller `runtime_security_initializer`@`0x30E70` does `STRH W0,[X19,#0x4FE]`. `sub_124AAC`(errno) | medium |
| `0xE7A0C` | `rasp_setpgid_check` | anti-debug / process integrity | `setpgid`(82) @`0xE82C0` (X16 runtime-assembled; **# medium**) | `setpgid(X0,X1)` with **stack-buffer pointers**, not real pid/pgid ⇒ deliberately-failing probe of carry/errno (interpose / orphan-reparent / launch-context check). No fs path, no MIB | `CSET W8,CS`; 3 compares merge at CSEL `0xE809C` (clean `0x81CD3CB3` / detected `0x1D5CA2DF`): thunk `sub_124A94` ret `0xE7CF4`, carry `0xE8088`, masked retval `0xE7F38`, all vs expected byte `var_6F` regenerated per-compare (anti-patch) | **Hard trap** `loc_E831C` **`UDF #0`@`0xE831C` + `BRK #1`@`0xE8320`**; detected NE arm calls `sub_124FE0`@`0xE816C`; verdict W0. `sub_124AAC` sink | high (mech.); # medium |
| `0xEC690` | `obf_sysctl_wrapper` | anti-debug (front-end) | `sysctl`(202) @`0xECA48` | `sysctl {CTL_SYSCTL(0),CTL_SYSCTL_NAME2OID(3)}` namelen=2 → **name→OID resolver** (avoids hookable `sysctlbyname`); name string via `sub_111E54` (**unrecovered**) | No JB branch here — ordinary libc wrapper error handling: success ⇒ `*a3=OID`, ret 0; CF=1 ⇒ `__error`, ret -1. Real decision is **upstream** in whoever reads the resolved OID | Anti-hook + **`UDF #0` CFI trap @`0xECBA0`**; `sub_124AAC`(errno)@`0xEC990`, `sub_111E54`(name) | low (target); high (mech.) |
| `0x11AA88` | `rasp_sysctl_check` | environment integrity | `sysctl`(202) @`0x11ABA8` | `sysctl {CTL_KERN(1),KERN_OSVERSION(65)}` namelen=2 (kern.osversion build string); version table `unk_12EBC0={16,17,18,26}` | Arg guard `a1==0||a2==0⇒-1`; carry vs `v33=0`; success ⇒ build string in caller buffer, ret 0; fail ⇒ errno, -1 | **Probe only**; decision downstream in `sub_11AFA4`@`0x11B2F8` (`buf[0]=='2'/'1'`, `buf[1]`→table `0x12EBC0`) & `sub_11B5A8`@`0x11B774`. `sub_124AAC`(errno),`sub_124DD0`(init) | high |

Notes: (1) `dword_13FAE0`@`0x13FAE0` is a **shared program-wide RASP verdict bitmask** (jailbreak bit `0x4`), also read/written by `runtime_security_initializer`@`0x2B2EC` and `sub_25780`/`sub_2640C`/`sub_28AD0`/`sub_2A728`. (2) `0x7146C` carries a documented **site↔number DISCREPANCY**: dynamic emulation read `X16=202`(sysctl) at the `0x79950` site while static register-fingerprinting assigns sysctl to `0x7B184` and csops to `0x79950`/`0x79AF8` — the exact per-site mapping is medium confidence, though the *set* {169,169,202} is firm.

---

## 3. Detection categories

### 3.1 Jailbreak filesystem / mount enumeration — `getfsstat64(347)`
Functions: **`0xE5C58` `jb_filesystem_scan_1`**, **`0xECBA8` `jb_filesystem_scan_2`**.

Both use the two-call `getfsstat64` idiom: a first `SVC` with `buf=NULL, bufsize=0, flags=MNT_NOWAIT(2)` returns the **mount count**, then (in `0xE5C58`) a second `SVC` fills an `alloca(count * 2168)` buffer. The stride **2168 is exactly `sizeof(struct statfs)`** on 64-bit Darwin (`f_fstypename[16] + f_mntonname[1024] + f_mntfromname[1024] + header`), confirming the code walks the mount table entry-by-entry and string-compares each `f_mntonname`/`f_mntfromname` against 4 runtime-decoded mount-name targets (`v34[0..3]`; records `0xB49EDB`/8, `0xB49EEB`/14, `0xB49F01`/7, `0xB49F10`/4). This detects a jailbreak that mounts a rootless/bind overlay (e.g. a `/var/jb` union mount or a remounted root) that a naive path check would miss. `0xE5C58` combines the mount walk with `access(33)`@`0xE5F24` and `stat64(338)`@`0xE7864` on a 5th path record (`0xB49F1C`/18); `0xECBA8` chains `getfsstat64` with two `stat64` and one `access`, assembling full paths from 6 fragments via `sub_111E54`(strlen)/`sub_111F50`(strcpy)/`sub_111880`(strchr). `0xE5C58` self-defends with a `UDF #0` CFI trap (`0xE7A04`); `0xECBA8` is a pure probe returning a boolean into the shared context.

### 3.2 Jailbreak path-existence probes — `access(…, F_OK)` (33)
Functions: **`0x87974` `jb_access_path_scan_1`** (14 probes), **`0x8AE18` `jb_access_path_scan_2`** (8 probes) — 22 of the 24 total `access` sites.

Each probe: `access(decoded_path, F_OK)` via `SVC #0` (`LDP X16,X8,[X26,#0x1C0]`→X16=33, `W1=0`=F_OK), then `CSET W8,CS`. Carry **clear** = `access` returned 0 = **file present** = jailbreak artifact detected; carry set (`ENOENT`) = absent. The compare `CMP X8,#0` (decoded const `v115`/`v161`=0) feeds the flattening dispatcher CSEL (`0x8AD0C` in scan_1, next-state keys `0xF0FA9441`/`0x490CF350`), whose detected arm ORs bit `0x4` into `dword_13FAE0` and frees the decoded string; after all probes a tail gate (`0x89934` / `0x8C8C0`) fires the reaction chain if any bit is set. The 22 path strings are XTEA-family-decoded at call time (`decode_string_stage1`@`0x1104CC`, round consts `0x319ECC30`/`0x2A1E85BA`, key table `aDghykogriykgqz`), with the record `0xB49CEF` **len-45 uniquely matching `/Library/MobileSubstrate/CydiaSubstrate.dylib`** in the app's jailbreak vocabulary. The full path identities (Cydia/MobileSubstrate/apt/dpkg/sshd/bash/frida/`/var/jb`) are **inferred from the `access(F_OK)` shape and path-consistent lengths, not proven** — see §5/§6.

### 3.3 Code-signing / entitlement — `csops(169)`
Function: **`0x7146C` `rasp_csops_sysctl_core`** (2 of its 3 SVC sites).

`csops(pid, ops, useraddr, usersize)` is the canonical iOS code-signing / anti-debug probe. With `ops=CS_OPS_STATUS` the returned status word is inspected for bits such as `CS_VALID`(0x1, signature intact), `CS_DEBUGGED`(0x10000000, being/was debugged), `CS_GET_TASK_ALLOW`(0x4, debuggable/dev build) and `CS_PLATFORM_BINARY`. Two calls (`0x79950` 6-arg shape, `0x79AF8` 4-arg shape) suggest self-status plus a stricter second query. Detection is the carry-flag-**equality**-vs-decoded-constant test shared with the sysctl site (`v988[4]` at `0x7999C`/`0x7B498`); a hooked, blocked or faked `csops` (unexpected error or unexpected success) trips it, and the raw status word is also `STR`'d into the state struct for downstream folding. The exact `ops` selector and the specific bit mask are runtime-decoded and unresolved (medium confidence).

### 3.4 Anti-debug / process integrity — `setpgid(82)` + `sysctl` NAME2OID
Functions: **`0xE7A0C` `rasp_setpgid_check`**, **`0xEC690` `obf_sysctl_wrapper`** (plus the csops half of `0x7146C`).

`0xE7A0C` issues `setpgid` with **crafted stack-buffer pointers instead of a meaningful pid/pgid** — the call is *designed* to fail, and the check is purely on the resulting carry/errno and return value. A syscall interposer, an abnormal parent/launch context, or an orphan-reparented process yields a different errno than the decoded expected byte `var_6F` (regenerated before every compare to defeat patching). Three compares converge at CSEL `0xE809C` (clean `0x81CD3CB3` / detected `0x1D5CA2DF`); this is the **only function whose detected arm reaches a hard in-line trap** (`UDF #0`@`0xE831C` + `BRK #1`@`0xE8320`). `0xEC690` is a `sysctl {CTL_SYSCTL(0), CTL_SYSCTL_NAME2OID(3)}` **name→OID resolver** — the internal mechanism of `sysctlnametomib`/`sysctlbyname`, re-implemented via direct SVC to avoid the hookable symbol, feeding a sibling `kern.*` scalar reader that makes the actual decision. (The classic `sysctl KERN_PROC/KERN_PROC_PID → kinfo_proc.p_flag & P_TRACED` anti-debug read is the textbook use of this family; whether that specific MIB is the resolved target is not statically confirmed here — the name string is unrecoverable, hence `0xEC690` is low confidence on category.)

### 3.5 Environment integrity — `sysctl KERN_OSVERSION` / `sysctlbyname`
Functions: **`0x85D4C`**, **`0x11AA88`** (both `sysctl {CTL_KERN(1), KERN_OSVERSION(65)}`), **`0x86C90`** (`sysctlbyname(274)`).

`0x85D4C` and `0x11AA88` read the kernel **OS build-version string** (`kern.osversion`, e.g. `"22F76"`). `0x85D4C` pre-zeroes a 32-byte buffer (via bzero thunk `sub_124DD0`) and returns `1` when `OSVERSION[0] < '2'` — which is true both for a genuinely old iOS *and* for a **hooked/neutered `sysctl` that returns empty data** (buffer stays zero), making it a sysctl-tamper tell as well as a version gate. `0x11AA88` hands the build string to callers `sub_11AFA4`/`sub_11B5A8`, which switch on `buf[0]` (`'2'`/`'1'`) and index `buf[1]` into the version table `unk_12EBC0 = {16,17,18,26}` to derive an internal iOS major-version code — most plausibly to **select version-specific kernel/struct offsets** for other integrity checks rather than to fire a tamper response directly. `0x86C90` performs a named single-int kernel query whose name (`0xB49A51`, len40) is unrecovered; its verdict is one 16-bit code among dozens written into the aggregator's results buffer at `[X19,#0x4FE]`.

---

## 4. Anti-analysis techniques

1. **Direct `SVC #0` syscalls (libc-hook evasion).** All 38 kernel calls bypass `libSystem`; there is no imported `csops`/`sysctl`/`access`/`stat` symbol to interpose. A frida/`fishhook` interposer on the libc wrappers sees nothing. (Confirmed: 0 SVC sites outside these 10 functions; the RASP surface *is* the syscall surface.)

2. **Runtime-decoded syscall numbers.** `X16` is never an immediate. Numbers are assembled at the call site from obfuscated byte tables in the flattened state — e.g. `LDP X16,X8,[X26,#0x1C0]` (33), `LDR X16,[X19,#0x3F8]` (169/202), and for `sysctlbyname` `X16 = 18|(1<<8) = 274` assembled from two decoded bytes, issued via `SVC #0x80`. This defeats static "scan for `MOV X16, #imm; SVC`" signatures and forces per-state constant recovery. (`setpgid`@`0xE7A0C` even leaves the high byte ambiguous — a static reconstruction could assemble `0x0152`=338 instead of `0x52`=82 — so the exact number there is medium confidence.)

3. **Encrypted strings (`decode_string_stage1` @`0x1104CC`).** All check parameters — jailbreak paths, mount names, sysctl names — are ciphertext in the writable `__DATA0,__content0` segment (`0xB40000–0xC98000`, RW) and are decoded on demand by a keyed XTEA/RC5-family stream cipher (seed = record bytes[0..7], key table `aDghykogriykgqz`/`0xB4A971`, consts `0x319ECC30`/`0x2A1E85BA`). Static emulation yields only a **binary stage-1 intermediate** for all 208 unique records (100% `binary_or_decoy`); a second `DATA0`/key **pre-transform derived at runtime** is required for plaintext, so no path/name string was statically recovered.

4. **Encrypted IAT / runtime-filled GOT.** Two-tier import table (§5): 6 named imports bound by dyld, **242 hidden imports whose GOT slots are `0x0` on disk** and are filled at load time by a decrypted-string `dlsym` resolver. Hidden-import call sites decompile as `JUMPOUT(0)`, hiding the real target of every reaction/helper thunk.

5. **Interpose hooks wiring RASP onto I/O.** `__DATA,__interpose`@`0x13D340` holds four replacement/original pairs: `0x14F80`→(blank self), `0x15768`→`_read`, `0x15DA8`→`_pread`, `0x7130C`→`_mmap`. The `_mmap` replacement **`0x7130C` transfers into the csops/sysctl core `0x7146C`**, so anti-tamper integrity checks execute whenever the module maps pages — RASP is armed by function interposition, not a one-shot constructor.

6. **Control-flow flattening (32-bit state machine).** Every function is a flattened dispatcher: a state variable (e.g. `state ^ 0xB14B49C4` in `0x85D4C`, `^0x2E2A715E +0xC63E5AAC` in `0xE7A0C`) selects the next basic block via CSEL over decoded key constants. Detection is expressed as **state transitions, not branches**, so the deflattened C's `if (v33==v161)` lines are reconstructions of dispatcher edges, and any corrupted state falls through `B.NE` guards into a **`UDF #0`/`BRK #1` CFI trap** (`0xE7A04`, `0x86324`, `0xE831C`, `0xECBA0`). Byte-decode loops rebuild every compare constant on entry to each state as **anti-patch** cover, and false CFF branches inflate the call graph (this is why `0x7146C` is ~42 KB / 1378 BBs / ~1008 cyclomatic).

---

## 5. Tamper-response path (encrypted-IAT handlers) and what is runtime-only

### The import scheme (statically proven)
The Mach-O import skeleton is intact: `__TEXT,__stubs` `0x124998–0x125124` (161 stubs × 12 B, each `ADRP X16,slot@PAGE / LDR X16,[X16,slot] / BR X16`) and `__DATA,__got` `0x134000–0x1345E0` (188 slots). Crucially the **indirect symbol table and section `reserved1` are NOT stripped**, so every slot still carries its **library ordinal** — that is how the catalog attributes each hidden import to libSystem/libobjc/UIKit/etc.; only the **name strings are blanked** (242 of 248 undefined imports have an empty name).

- **Tier A — 6 dyld-bound imports** keep their names: `_dlopen`(135), `_dlsym`(136), `_malloc`(175), `_mmap`(183), `_pread`(212), `_read`(220). The `UNDEF` chained-fixup region is exactly `0xC98000–0xC98030` = 6 pointers — dyld's entire import table for the module.
- **Tier B — 242 hidden imports**: GOT slots are `0x0` on disk with no dyld fixup, filled at runtime. Bootstrap `sub_8008` (first `__text` fn) locates the image by testing `0x100000CFEEDFACF` (`MH_MAGIC_64` `0xFEEDFACF` + `CPU_TYPE_ARM64` `0x0100000C`); `sub_8190` resolves names with `MOV X0,#-2 (RTLD_NEXT); ADRL X1,<name>; BL _dlsym` (cluster at `0x8204+`), driven by constructors `InitFunc_0..7`@`0x1345E0`. The `dlsym` argument strings are the same encrypted `__content0` records, decrypted **in place** at load time. The scheme is **ordinal/slot-indexed, not hash-based** — the only hidden element is the name→address binding, delivered at runtime.

### `sub_124AAC` is `__error()`, not a reaction
The most-referenced hidden thunk (`sub_124AAC` → GOT `0x134260` → libSystem #91, **51 call sites**, concentrated in these RASP functions) decompiles as `JUMPOUT(0)` only because its slot is zero on disk. It is **`__error()`/`___error` (returns `&errno`)** — high confidence, verified by the libc idiom in `obf_sysctl_wrapper`: after `SVC` fails, `sub_124AAC()` → `X0=&errno`, then `*errno = err; return -1` (`0xEC990`/`0xEC844`). Other callers `LDR W8,[X0]` (read errno) or cache the pointer. So the ubiquitous `sub_124AAC` is **syscall/errno plumbing**, one call per syscall error path — *not* an abort/kill primitive. This is important: it means the many `sub_124AAC` calls in the checks table are error handling, and the *real* reactions are a smaller, distinct set.

### The actual reaction thunks (best static IDs)
Reactions follow one shape — **call a resolved NORETURN import, backstopped by `UDF #0`/`BRK #1`**. Identified by noreturn position + library ordinal + argument shape (names encrypted):

| Stub | GOT | Hidden import | Static signature | Likely identity |
|---|---|---|---|---|
| `0x124B24` | `0x1342D0` | libSystem #107 | noreturn, **no args**, at `0x11CF0`/`0x421E8` → `UDF/BRK` | **`abort()`-class hard kill** (highest conf.) |
| `0x124AA0` | `0x134258` | libSystem #88 | noreturn, **one ptr arg (X0)**, at `runtime_security_initializer`@`0x3153C`, `sub_45A08`@`0x46F94`, `sub_3C154`@`0x3CF18`; often paired with an ObjC call then `UDF #0` | `exit`/`pthread_exit`/`longjmp`/`abort_with_payload`-class controlled termination |
| `0x124F20` | `0x134210` | **libobjc** #206 | noreturn libobjc, at `0x3E4EC` → `UDF/BRK` | `objc_exception_throw`-class |
| `0x124C80` | (via `off_134270` `__stack_chk_guard`) | libSystem | fail-handler for canary double-deref in `sub_8190` | **`___stack_chk_fail`** |

So the jailbreak/anti-debug scanners **accumulate** verdicts (into `dword_13FAE0` or the flattened context), the aggregator `runtime_security_initializer` folds them, and enforcement is a **hard process-stop via an imported noreturn primitive with a `UDF`/`BRK` backstop** — plus the standalone in-line `UDF #0`/`BRK #1` traps that guard the flattening (`0xE7A04`, `0x86324`, `0xE831C`, `0xECBA0`) and the `_mmap`→`0x7146C` integrity trigger.

### Runtime-only residue
- **Exact names of all 242 hidden imports** — including #88/#107/#206 — are DP-encrypted with a runtime-derived key and are **not statically recoverable**; the reaction identities above are inferences (`#91=__error` essentially certain; abort/exit/objc_exception_throw medium).
- **Every check parameter**: the `csops ops` selector and status mask, the precise `sysctl`/`sysctlbyname` MIB/name bytes and compare constants, and **all 22 jailbreak path strings + 4 mount-name strings** (only the len-45 `CydiaSubstrate.dylib` is length-pinned; the rest are inferred).
- **The GOT-writer loop and name→slot ordering** (CFF-flattened, slot addresses computed from the runtime base — no clean static xref).

---

## 6. Honest limits and recommended dynamic next steps

**Limits (what this report does not prove):**
- **No jailbreak path/mount/sysctl string is statically recovered.** All 208 decoded records are `binary_or_decoy`; the `ios_runtime` Mach-O contains **zero** plaintext jailbreak strings (`strings | grep -iE 'cydia|substrate|frida|/var/jb…'` → 0 hits). The concrete indicator lists that *were* recovered belong to the **host `Revolut` executable** (`analysis/host/Revolut.suspicious_strings.txt`: 30 rootful JB paths, 9 `/var/jb` rootless paths, 15 dylib names, cydia/sileo URL schemes, `sysctl.proc_translated`/`hw.*` names, Frida env vars) and to its bundled Incognia/Seon/IncdOnboarding SDKs — **not** to `ios_runtime`'s protected pool. Do not attribute those strings to an `ios_runtime` decoder record.
- **The reaction is not statically pinned to a named function.** `#88/#107/#206` identities are argument-shape/ordinal inferences.
- **Two medium/low-confidence items in the table**: the `0x7146C` per-site syscall mapping (the {169,169,202} set is firm; which site is which is not), and the `0xEC690` NAME2OID target/subcategory (mechanism high, resolved name unknown). The `0xE7A0C` `setpgid`=82 number is a static inference (emulation never reached that SVC; `svc_sites=0`).
- The syscall count is **38 confirmed** (not 39); the two-pass `getfsstat64` in `0xE5C58` is easy to miscount as one logical check.

**Recommended dynamic recovery (Frida / LLDB on a jailbroken device or emulator):**
1. **Breakpoint every `SVC #0` site** (the 38 EAs in §1/§2) and dump `X16` and `X0–X5` plus pointed-to memory to read the real `csops ops`, the exact `sysctl`/`sysctlbyname` MIB/name, and — for the 22 `access` + 3 `stat64` sites — the **decoded path strings** in `X0`. This resolves §3.1–3.5 targets and the `0x7146C` site↔number mapping in one pass.
2. **Dump the filled GOT live** (`scripts/frida_dump_iat.js`) and re-import (`scripts/ida_import_iat_dump.py`) to attach real names to all 242 hidden slots — definitively identifying `sub_124B24`/`sub_124AA0`/`sub_124F20` and confirming `sub_124AAC=__error`.
3. **Trace the verdict path**: watch `dword_13FAE0`@`0x13FAE0` and the aggregator writes at `[X19,#0x4FE]`, then step from a forced-detection state into the noreturn thunk to observe the **actual policy action** (abort vs exit vs exception vs silent-flag/state-corrupt).
4. **Hook `decode_string_stage1`@`0x1104CC`** (return-value tap) to harvest all plaintext check parameters at once, sidestepping the unrecovered `DATA0` pre-transform.
5. **Confirm the interpose trigger**: map a page and verify `0x7130C`→`0x7146C` fires the csops/sysctl core, and that a `setpgid`/`csops` interposer flips the corresponding verdict bit.

**Key EAs:** functions `0x7146C`,`0x87974`,`0x8AE18`,`0xE5C58`,`0xECBA8`,`0x85D4C`,`0x86C90`,`0xE7A0C`,`0xEC690`,`0x11AA88` · verdict global `dword_13FAE0`@`0x13FAE0` · aggregators `runtime_security_initializer`~`0x30970`/`0x2B2EC` · interpose `0x13D340` (`_read`/`_pread`/`_mmap`→`0x7146C`) · stubs `0x124998–0x125124` · got `0x134000–0x1345E0` · errno thunk `sub_124AAC`(GOT `0x134260`) · reaction thunks `0x124B24`/`0x124AA0`/`0x124F20` · string decoder `0x1104CC` (key `0xB4A971`) · encrypted strings `__content0` `0xB40000+`.
**Source files:** `analysis/REPORT.md`, `analysis/RASP_0x7146C.md`, `analysis/IPA_REMAINDER_REPORT.md`, `analysis/static_iat/iat_catalog.json`+`iat_stubs.csv`, `analysis/static_decryption/decoded_records.json` (208 records, all decoy), `analysis/host/Revolut.suspicious_strings.txt` (host indicators), `analysis/scripts/frida_dump_iat.js`+`ida_import_iat_dump.py`.
