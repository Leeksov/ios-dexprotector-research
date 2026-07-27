# ios_runtime ⇄ Revolut — API / Linkage Surface

Static analysis (offline: `nm`, `otool`, `dyld_info`, `xxd`, hand-decoded bind
opcodes, `iat_catalog.json`). No IDA/dynamic tools used.

- **ios_runtime**: `Payload/Revolut.app/Frameworks/ios_runtime.framework/ios_runtime`
  — Mach-O arm64 dylib, `LC_ID_DYLIB = @rpath/ios_runtime.framework/ios_runtime`,
  classic `LC_DYLD_INFO_ONLY` linkedit.
- **host**: `analysis/host/Revolut` — Mach-O arm64 executable, `LC_DYLD_CHAINED_FIXUPS`.

---

## VERDICT — load-time-only protection library, NOT a callable API service

`ios_runtime` exposes **no public API**. It exports **zero symbols**, and the host
binds **zero symbols** from it. The entire host↔runtime relationship is a single
**hard `LC_LOAD_DYLIB` dependency** whose only effect is to force dyld to map the
framework and run its **8 module initializers + apply its `__interpose` section**
before the host executes. Its role beyond the documented RASP checks is the
**syscall-interposition layer** (`_read`/`_pread`/`_mmap`/`_malloc`) that backs
DexProtector's transparent on-access content decryption — still a load-time /
interpose mechanism, not a function the host calls by name.

---

## 1. ios_runtime exports — NONE (empty export trie)

| Probe | Result |
|---|---|
| `nm -gU ios_runtime` | **0 symbols** |
| `dyld_info -exports` | trie present, **0 entries** |
| `LC_DYLD_INFO_ONLY` | `export_off 1792`, **`export_size 0`** |
| `LC_DYSYMTAB` | `iextdefsym 1`, **`nextdefsym 0`** (0 external defined symbols) |
| `LC_SYMTAB` | `nsyms 249`, **`strsize 64`** (string table blanked — only the 6 named imports fit) |

There are **no real exported symbols and no DexProtector-obfuscated exported
symbols** — the export trie is genuinely empty. Nothing outside the image can
resolve a symbol against `ios_runtime`.

## 2. What the host imports from ios_runtime — NOTHING bindable

- Host **does** load it (hard dependency, not weak):
  `otool -L` → `@executable_path/Frameworks/ios_runtime.framework/ios_runtime`
  (compat/current version `0.0.0` — re-linked by DexProtector). It is the **last
  of 134 `LC_LOAD_DYLIB` entries** (dylib ordinal 134).
- Host **binds 0 symbols** from it: in `Revolut.fixups.txt` (`dyld_info -fixups`,
  bind targets rendered as `dylib/_symbol`), the token **`ios_runtime/` appears 0
  times**. Every host bind resolves against other dylibs
  (AuthadaAuthenticationLibraryUnbundled, Trustdock*, system frameworks, …).

Because ios_runtime exports nothing, binding from it is impossible by
construction. The linkage is **presence-only**: loading the dylib runs its
constructors and installs its interposers. There is no decrypt/attestation/
integrity function the host calls into.

## 3. ios_runtime's own imports (what it pulls from the OS)

- **13 `LC_LOAD_DYLIB` dependencies**: UIKit, CFNetwork, CoreGraphics, CoreImage,
  CoreText, Security, Metal, WebKit, libc++, Foundation, libobjc, libSystem,
  CoreFoundation. Two `LC_RPATH`: `@executable_path/Frameworks`, `@loader_path/Frameworks`.
- **248 undefined imports**, of which **242 are name-blanked** and only **6 carry
  real names** (Tier-A, from `iat_catalog.json`; corroborated by hand-decoding the
  112-byte classic bind stream). All 6 are from **libSystem (ordinal 12)**:

  | symbol | role |
  |---|---|
  | `_dlopen` | dynamic IAT bootstrap |
  | `_dlsym`  | dynamic IAT bootstrap |
  | `_malloc` | allocator (+ interposed, see §4) |
  | `_read`   | interposed |
  | `_pread`  | interposed |
  | `_mmap`   | interposed |

  The 242 blanked undefined symbols have **no bind opcodes** — dyld never resolves
  them. DexProtector strips their names and resolves them itself at runtime via
  `dlopen`/`dlsym` (classic IAT-hiding). That is why the only names it lets dyld
  bind are the `dlopen`/`dlsym` bootstrap pair, the allocator, and the 3
  file-I/O interpose originals. `stub_count 161`, `got_count 188`.

## 4. Interpose targets — 4 entries (one more than the documented 3)

`__DATA,__interpose` = 0x40 bytes = **4 `{replacement, replacee}` pairs**. On disk
the replacee pointers are 0 and are bound to the libc originals at load. Mapping
the 6-symbol bind stream onto the replacee slots (0x13d348/58/68/78) gives:

| # | interposed libc fn | replacement (ios_runtime `__text`) |
|---|---|---|
| 1 | `_read`   | `0x14f80` |
| 2 | `_pread`  | `0x15768` |
| 3 | `_mmap`   | `0x15da8` |
| 4 | **`_malloc`** | `0x7130c` |

`_read`/`_pread`/`_mmap` are the previously documented trio (transparent
decryption of the app's own file/page reads). **`_malloc` is a 4th interpose
target** not previously noted (allocator hook — likely to serve/track buffers for
decrypted content). The clustered replacements (0x14f80–0x15da8) are the file-I/O
trio; the malloc replacement (0x7130c) sits elsewhere in `__text`.

Supporting layout: `__DATA0,__content0` = **0x158000 (~1.4 MB)** encrypted payload,
and `__DATA,__common` bss = **~0xa00221 (~10.5 MB)** scratch — consistent with the
interposers decrypting `__content0` into anonymous memory on access.

## 5. Constructors — 8 module initializers

`__DATA,__mod_init_func` = 0x40 bytes = **8 constructor pointers**:
`0x28a30, 0x21e14, 0x2adbc, 0x31548, 0x31674, 0x50834, 0x50e3c, 0x520c8`.
These run at load (RASP checks, dynamic IAT resolution via dlopen/dlsym, interpose
setup / content-decryption bootstrap). Combined with the interpose section, this is
the whole of ios_runtime's externally-observable behavior — **no callable entry
points**.

## Evidence chain (reproduce)

```
nm -gU ios_runtime                      # -> 0
dyld_info -exports ios_runtime          # -> empty trie
otool -l ios_runtime | grep export_     # -> export_size 0
otool -L Revolut | grep ios_runtime     # -> hard LC_LOAD_DYLIB, ordinal 134
grep -c 'ios_runtime/' Revolut.fixups.txt   # -> 0 host binds
# classic bind stream @off 2721424/112B decodes to exactly:
#   _dlopen _dlsym _malloc _mmap _pread _read (all libSystem/ord 12)
# interpose replacee slots bound to: _read _pread _mmap _malloc
```
