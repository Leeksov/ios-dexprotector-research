# Bootstrap & anti-emulation

The GOT of `ios_runtime` is empty on disk: of 253 slots only 6 are bound by
dyld (`dlopen`, `dlsym`, `malloc`, `mmap`, `pread`, `read`). The undefined
symbols in the symbol table have empty names. Yet `InitFunc_0` already calls
through the GOT, so something must run before the constructors.

That something is the `malloc` interpose. dyld applies `__interpose` to every
image in the launch closure, so the first `malloc()` anywhere in the process
(libSystem / libobjc initialisation) lands in `hook_malloc` (`0x84764`), which
runs the one-shot `dp_bootstrap_lazy_init` (`0x848C4`), before libobjc
parses this image and before any constructor.

```c
void *hook_malloc(size_t size) {
  if (g_bootstrap_done == 0) dp_bootstrap_lazy_init();
  return malloc(size);
}
```

## Sequence

```mermaid
sequenceDiagram
    autonumber
    participant D as dyld / libSystem
    participant M as hook_malloc
    participant B as dp_bootstrap_lazy_init
    participant K as kernel (raw SVC)
    participant O as libobjc
    participant C as constructors

    D->>M: first malloc()
    M->>B: g_bootstrap_done == 0
    B->>K: sysctl {CTL_KERN, KERN_OSVERSION}
    Note over B: may defer until N mallocs on some OS builds
    B->>B: scan back from own code for 0xFEEDFACF (own header)
    B->>B: exclusive-monitor probe (anti-emulation)
    B->>K: csops(CS_OPS_STATUS) x2: CS_DEBUGGED / CS_PLATFORM_BINARY
    B->>B: HKDF-SHA256(salt, __text) → AES-GCM keys
    B->>B: decrypt __content10 (import table) and __content9 (white-box tables)
    B->>B: dlopen/dlsym every import → fill 247 GOT slots
    B->>K: task_info(TASK_DYLD_INFO)
    B->>B: check dyld notifier first instruction (BRK #0 ⇒ debugger)
    loop every loaded image that carries the protector markers
        B->>B: WB-AES unwrap section keys
        B->>B: __content1 → replaces __content2 string pool (AES-CTR)
        B->>B: __content7/8 hex ObjC names → decoded in place (AES-CTR)
        B->>O: sel_registerName() for every selref
    end
    B-->>M: done
    D->>O: map_images (sees real ObjC names)
    D->>C: run InitFunc_0 … InitFunc_9
```

## Anti-emulation & anti-analysis in the bootstrap

| Where | Trick | Effect on a naive emulator |
|---|---|---|
| `0x8AF04` | `str wzr,[x8]; ldaxr w9,[x8]; str w9,[x8]; stlxr w10,w9,[x8]` | On real hardware the plain `STR` clears the exclusive monitor ⇒ `STLXR` fails (`w10 = 1`). Unicorn/QEMU return 0 ⇒ bootstrap silently exits. |
| `0x8639C` | raw `SVC` `sysctl(kern.osversion)` | carry flag must be clear; wrong value defers init |
| `0x8B7D8`, `0x8D0A0` | raw `SVC` `csops` | `CS_DEBUGGED` ⇒ abort bootstrap silently |
| - | header scan from `dp_bootstrap_lazy_init & mask` for `0xFEEDFACF` | image loaded at base 0 ⇒ "header == NULL" ⇒ bail out |
| `0x8E490` | `task_info(TASK_DYLD_INFO)` → `dyld_all_image_infos->notification`, read its first instruction | `BRK #0` there = lldb attached ⇒ API bit + abort; a missing structure crashes the emulator |
| per-image loop | gate `sub_139D2C` + presence of own image in `infoArray` | own image missing from the list ⇒ string pool & ObjC names never decoded |

```mermaid
flowchart LR
    S(["first malloc"]) --> A{"kern.osversion<br/>gate"}
    A -- defer --> X(["return"])
    A -- ok --> H{"own header<br/>found?"}
    H -- no --> X
    H -- yes --> E{"STLXR failed?<br/>(real CPU)"}
    E -- "no (emulator)" --> X
    E -- yes --> CS{"csops:<br/>CS_DEBUGGED?"}
    CS -- yes --> X
    CS -- no --> G["decrypt imports<br/>bind GOT"]
    G --> T{"dyld notifier<br/>starts with BRK?"}
    T -- yes --> X2(["API bit 0x1<br/>skip decryption"])
    T -- no --> P["per-image:<br/>pool · ObjC names · selrefs"]
    P --> OK(["g_bootstrap_done = 1"])
```

## Bypasses used in our emulators

```python
# exclusive monitor: emulate the real-CPU result
emu.add_hook(B + 0x8AF14, lambda uc, *_: uc.reg_write(UC_ARM64_REG_X10, 1))
# raw SVC: succeed (carry clear); csops → 0x3301 (CS_VALID|CS_HARD|CS_KILL|CS_ENFORCEMENT|CS_REQUIRE_LV)
# task_info(17): fake dyld_all_image_infos, notification -> "pacibsp; ret",
#                infoArray MUST contain our own image (keep it within the first 64 entries)
# load at a non-zero slide and apply rebases
```

See [`tools/emu/emu_boot.py`](../tools/emu/emu_boot.py) (raw unicorn) and
[`tools/bench/bench.py`](../tools/bench/bench.py) (Chomper).

## The protector's own import binder

The decrypted `__content10` is a table of records
`{GOT address, symbol, library path, flags[, 8 extra bytes]}`, for example
`0x1bc480 _OBJC_CLASS_$_UIAlertAction /System/Library/Frameworks/UIKit.framework/UIKit`.
`dp_bind_encrypted_imports` (`0x823DC`) walks it with `dlopen`/`dlsym` and writes
the GOT. It also fixes `__cfstring` isa pointers and ObjC class references.
Recovered map: [`data/maps/got_map.json`](../data/maps/got_map.json),
applied to the IDB by [`tools/ida/apply_imports.py`](../tools/ida/apply_imports.py)
(names + SDK prototypes from `iphoneos64_sdk17.til`).
