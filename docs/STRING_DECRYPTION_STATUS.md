# Protected-string decryption — static status (`ios_runtime`)

Question: can the DexProtector-protected strings (jailbreak paths, sysctl names,
hidden-import names) in `ios_runtime`'s `__content0` be recovered **statically**?

**Answer: no — plaintext is gated behind the dyld loader. The static ceiling is
the stage-1 intermediate. This is now proven, not assumed.**

## What was tested

1. **Reimplemented decoder (baseline).** `static_string_extractor.py`'s
   `transform()` (32-round keyed stream, key = `__content0:0xB4A971`
   `"DghykoGrIykGqz…"`) decodes every record to `binary_or_decoy`.
2. **Real decoder emulated** (`dp_decode_emulate.py`): drove the *actual*
   `decode_string_stage1` @`0x1104CC` (74 BBs, cyclomatic 57) under Unicorn on 10
   records. Output is **byte-identical to the reimplementation** — so `transform()`
   was correct, and the decoder genuinely emits a **binary intermediate**, exactly
   as IDA's own comment on `0x1104CC` states ("do not label output as plaintext
   until DATA0/key pre-transform is recovered"). Example: record `0xB498A9`
   (used by `0x7146C`/`0xCDCC`) → `` `\x11#v\xe1\xdb\xda:\xfc\xa0A\x9bU\xc5. ``.
3. **Constructor pre-transform** (`dp_content0_unpack.py`): emulated the 8
   `__mod_init_func` constructors (+bootstrap) and diffed `__content0` before/after.
   Result: **`content0_changed = 0`, `key_changed = False`** — naïve emulation
   never reaches the decrypt, because (see below) the constructor bodies are
   runtime-resolved.

## Why it is loader-gated (evidence)

- **`InitFunc_0`@`0x28A30`** (first `__mod_init_func`, `0x1345E0`) is a CFF stub
  whose only real work is `sub_124B0C()` — an **encrypted-IAT thunk** (`JUMPOUT(0)`,
  runtime-resolved), backstopped by `__udf(0)`. The constructor logic is itself
  hidden behind the runtime GOT.
- **`sub_8190`** (the import/GOT resolver) resolves ~10 symbols via
  `dlsym(RTLD_NEXT, <obfuscated name>)` where the names (`"sowlxmwJcDdjGfeH"`,
  `"DsfFHFECwaHDitHlFlHgpBGCGfp"`, …, `__content0` C-strings) must be decrypted in
  place *before* this runs, and additionally **opens and reads a file**
  (`fopen(aXahuujqxjfefkj,"r")`→`fseek`→`ftell`→`malloc`→`fread`) and scans for the
  image via magic `0x100000CFEEDFACF` (`MH_MAGIC_64` + `CPU_TYPE_ARM64`).

So the `__content0`/key pre-transform depends on: the runtime **image base**
(magic scan), a **file read**, working **`dlsym`**, and **encrypted-thunk**
constructor bodies. It is not a self-contained static loop; reproducing it
requires emulating the full DexProtector loader (with a virtual FS serving the
self-read, faked dlsym, and image relocation) — past which the anti-analysis
(`UDF/BRK` traps, magic checks) makes a static Unicorn run brittle and uncertain.

## Consequence for the other tracks

- **Hidden-import NAMES (IAT):** the `dlsym` argument strings are the same
  loader-decrypted `__content0` records ⇒ names are **not statically recoverable**.
  The IAT is, however, fully attributable by **library ordinal** (indirect symbol
  table + `reserved1` are *not* stripped) plus noreturn/arg-shape inference — that
  is the static ceiling already reached in `RASP_FULL_REPORT.md` §5.
- **Jailbreak path / sysctl-name strings:** not in `ios_runtime` plaintext; the
  real indicator lists live in the **host `Revolut` binary** and its SDKs — the
  productive static path (see `HOST_INDICATORS.md`).

## To actually get the plaintext (out of pure static)

Dynamic tap is one hook: return-value tap on `decode_string_stage1`@`0x1104CC`
yields every plaintext parameter at once; or dump `__content0` after load. Both
need the app running. Alternatively, a full loader-emulation harness (virtual FS +
dlsym stubs + image relocation) could in principle unpack `__content0` offline,
but is a separate, high-effort project with low confidence given the anti-analysis.

## Artifacts
`dp_decode_emulate.py`, `dp_content0_unpack.py`, `rasp_workflow/decode_emulate.json`,
`rasp_workflow/content0_unpack.json`.
