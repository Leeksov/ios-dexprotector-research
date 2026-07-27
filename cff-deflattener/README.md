# DexProtector CFF optimizer for IDA 9.4

This plugin removes the dispatcher edges used by the ARM64
DexProtector-style control-flow flattening found in `ios_runtime`.
It works on Hex-Rays microcode at `MMAT_LOCOPT`; it does not patch the Mach-O.

## Installation

Copy both files into the IDA user plugin directory:

```text
dp_cff_optimizer.py
dp_cff_core.py
```

On macOS the directory is normally:

```text
~/.idapro/plugins/
```

Only `dp_cff_optimizer.py` needs to be linked at the plugin root when it
resolves back to this source directory; it imports `dp_cff_core.py` from the
same source directory.

Restart IDA. The Output window should contain:

```text
[DP-CFF] installed (CFG rewrite enabled)
```

Open pseudocode for a flattened function. The optimizer runs automatically
before Hex-Rays structures the function. The supplied `ios_runtime` cache
contains 208 detected CFF functions. The current cache admits all 208 after
disposable CFG verification. Of these, 198 disconnect the dispatcher using
only proven state-to-case edges (196 from the core passes plus `0xCDCC` and
`0x10A208` from the residual finite-state selector, `RESIDUAL_FINSEL_ALLOW`).
The remaining 10 use the semantics-preserving residual-root localization
described below. Real fresh F5 pseudocode generation succeeds for all 208.
Note: `mba.verify()` is necessary but not sufficient for a function to be
promoted — `0x3CF24`/`0x7146C` pass verify yet produce no/degenerate cfunc, so
the residual selector is gated to a real-F5-confirmed allowlist.

For a function that does not yet have a `.cff_<EA>.json` report, prepare its
state map once before pressing `F5`:

```python
import dp_cff_optimizer as dp

dp.dp_cff_prepare()        # current function
dp.dp_cff_prepare(0x7146C)
```

The expensive assembly scan is cached and deliberately kept outside the
Hex-Rays maturity callback. This prevents UI stalls on thousand-block
functions. Existing reports are loaded immediately.

To discover flattened functions across another IDB and build a persistent
index:

```python
summary = dp.dp_cff_prepare_batch()
```

The cache is saved next to the input as `ios_runtime.dp_cff_cache.json` and
loaded automatically on later IDA sessions. For a bounded trial:

```python
summary = dp.dp_cff_prepare_batch(max_functions=20)
```

Before admitting newly discovered functions to full mode, run the disposable
microcode preflight:

```python
result = dp.dp_cff_preflight()  # current function
batch = dp.dp_cff_preflight_batch()
```

Only functions that disconnect the dispatcher, clean the CFG and pass
`mba.verify()` are placed in the persistent full-mode allowlist.

## Runtime controls

Run these commands in the IDAPython console:

```python
import dp_cff_optimizer as dp

# Detection and transition statistics only; do not rewrite the CFG.
dp.dp_cff_config(audit_only=True)

# Enable actual deflattening.
dp.dp_cff_config(audit_only=False)

# Temporarily disable/enable processing.
dp.dp_cff_config(enabled=False)
dp.dp_cff_config(enabled=True)

# Inspect or export per-function diagnostics.
dp.dp_cff_last_results()
dp.dp_cff_export("/tmp/dp_cff_results.json")

# Persist/load prepared state maps explicitly.
dp.dp_cff_save_cache()
dp.dp_cff_load_cache()
```

After changing the mode, press `F5` again or refresh the pseudocode so that
Hex-Rays builds fresh microcode.

## Safety and fallback behavior

The optimizer requires a high-indegree dispatcher and a matching local-state
load/decode/compare fingerprint. It accepts sparse functions with only a few
direct state constants because microcode enrichment can recover states hidden
behind selectors, stack promotion and computed frame aliases. It leaves
ordinary functions and low-confidence candidates unchanged.

Constant propagation is bounded by depth, node count, edge count, and a
per-function time budget. The resolver handles exact finite value sets across
phi merges, multi-level fan-in paths and read-only scalar loads. Join blocks
containing real side effects are specialized onto their incoming edges; the
side effects are not skipped.

If a residual state remains genuinely runtime-dependent, the optimizer does
not guess its target. It copies only the dispatcher root and redirects every
reachable edge back to that private root. The original central entry becomes
unreachable while the original comparison subgraph is reused exactly. This
keeps the transformation bounded on thousand-block functions, but it can
leave a local state loop in pseudocode. Disable this fallback when measuring
edge-exact deflattening:

```python
dp.dp_cff_config(localize_residual_dispatcher=False)
```

With localization disabled, 196 / 208 functions pass the same strict
preflight. The 12 localized functions are listed in `VALIDATION.md`.

States proven to loop inside the dispatcher are replaced with local reducible
loop blocks. The trap repeats the same private state-slot write, which is
semantically inert and prevents Hex-Rays' late optimizer from oscillating on
an empty self-loop. Self-state joins with real side effects get a
body-preserving loop, so stores and calls are not discarded.

```python
dp.dp_cff_config(rewrite_loop_traps=True)
```

Shared selector diamonds are cloned per resolved incoming state. Both passes
are enabled for the supplied `ios_runtime` allowlist:

```python
dp.dp_cff_config(rewrite_shared_selectors=True)
```

`FULL_READY_ONLY=True` remains the safety boundary: unvalidated functions are
left unchanged, even while both aggressive modes are enabled.

The IDB also contained incorrect explicit `__noreturn` types. Of 130 prepared
functions marked `__noreturn`, 124 had a reachable ARM64 `RET`. Leaving those
types in place made Hex-Rays truncate their callers after the first call.
The read-only audit and guarded repair scripts are:

```text
dp_cff_noreturn_audit.py
dp_cff_fix_false_noreturn.py
```

The reproducible address list, validation runners and the authoritative 208
generated pseudocodes are included in:

```text
cff_208_addresses.json
dp_cff_headless_validate.py
dp_cff_headless_batch.py
validation_f5_208_fullready_fresh/
```

For initial validation on another binary, start in audit mode:

```python
dp.dp_cff_config(audit_only=True, verify=True, verbose=True)
```
