# Validation results

Binary: `ios_runtime` from Revolut 10.139  
IDA / Hex-Rays: 9.4  
Architecture: ARM64

## Current whole-IDB result

- IDA functions scanned: 1,153
- Broad complex-CFG candidates: 339
- High-confidence DexProtector CFF functions: 208
- Recovered states: 6,013
- Direct case mappings: 5,829
- States resolved to a case or exit: 6,013 / 6,013
- Edge-exact deflattening: 198 / 208 (was 196; +2 from the residual
  finite-state selector, real-F5-confirmed: `0xCDCC`, `0x10A208`)
- Semantics-preserving residual-root localization: 10 / 208
- Validated full-mode allowlist: 208 / 208
- Real Hex-Rays F5 generation: 208 / 208

### Residual finite-state selector (2026-07-26)

An additive pass (`_apply_residual_finite_selector`, gated by
`RESIDUAL_FINSEL_ALLOW`) edge-exactly deflattens residual dispatcher joins that
the dispatcher-excluded passes cannot resolve: it snapshots each join's finite
state set on the pristine graph (keyed by the stable store EA) and synthesizes a
raw load template for memory-slot state whose dispatcher load is hidden inside a
decode expression. Preflight flipped 4 functions, but **real F5** — not
`mba.verify()` — is the acceptance gate: `0x3CF24` (no cfunc) and `0x7146C`
(degenerate) are verify-valid yet Hex-Rays-hostile, so only the two confirmed
functions are allowlisted. Non-allowlisted functions are byte-identical to the
original transform.
- Final fresh corpus: 1,992,022 characters, 56,653 lines
- Functions changed versus the previous corpus: 34
- Empty pseudocode files: 0
- F5 failures: 0
- Persistent cache format: version 5

The authoritative cache and generated pseudocode are:

```text
ios_runtime.dp_cff_cache.json
validation_f5_208_fullready_fresh/*.c
```

Full hook mode is admitted only when the original dispatcher root becomes
unreachable, CFG cleanup completes and `mba.verify()` passes. For 196
functions this follows entirely from proven state edges. For 12 functions a
compact private-root fallback preserves the unresolved comparison logic
without guessing. This distinction is kept explicit: a localized function
may still contain a local state loop in F5 output.

## Type-metadata regression

IDA declared 130 of the 208 functions as `__noreturn`. A flow-graph audit
found a reachable ARM64 `RET` in 124 of them. These 124 attributes were
removed without changing the remaining prototype, and all 1,153 Hex-Rays
function caches were invalidated.

The post-fix audit reports:

- declared `__noreturn`: 6
- declared `__noreturn` with reachable `RET`: 0
- retained true/non-returning candidates: 6

This matters independently of CFF removal: before the repair, Hex-Rays
truncated callers at the first falsely non-returning call. The corrected
corpus is 606,424 characters larger than the pre-fix export and exposes 193
stage-1 decoder calls across 47 prepared callers.

Audit artifacts:

```text
noreturn_audit.json
noreturn_fixes.json
dp_cff_noreturn_audit.py
dp_cff_fix_false_noreturn.py
```

## Important functions

### `runtime_security_initializer` at `0x2B2EC`

- states mapped: 244 / 245
- strict full-mode preflight: passed
- dispatcher after rewrite: unreachable
- final F5 pseudocode: 56,142 characters

### `decode_string_stage1` at `0x1104CC`

- states mapped: 14 / 15
- strict full-mode preflight: passed
- false `__noreturn` prototype corrected
- final F5 pseudocode: 9,285 characters
- the real return at `0x110E18` is retained

### RASP core at `0x7146C`

- states mapped: 358 / 359
- unresolved edges: 10
- edge-exact preflight: rejected
- validated mode: residual-root localization
- real fresh F5 pseudocode: generated, 214,698 characters

### Large residual graph at `0x10A208`

- states mapped: 244 / 245 plus one exit
- unresolved direct-join edges: 15
- selector-clone cap: 64
- edge-exact preflight: rejected
- validated mode: residual-root localization
- real fresh F5 pseudocode: generated, 118,406 characters

## Residual-root localization set

These 12 functions still contain at least one runtime-dependent state path
when the localization fallback is disabled:

```text
0xCDCC 0x2640C 0x32968 0x34550 0x38620 0x3CF24
0x50E3C 0x53D74 0x7146C 0x7E1C8 0x10A208 0x123294
```

## Scope of the result

The 208-function set is exhaustive for candidates detected in this specific
IDB, not a universal claim for every CFF implementation. The plugin does not
patch Mach-O bytes. The 196/12 split is deliberate: ambiguous runtime
control-flow is preserved rather than guessed. Therefore 208 / 208 means
"verified and F5-safe for this IDB", not that all 208 functions have every
state loop statically eliminated.
