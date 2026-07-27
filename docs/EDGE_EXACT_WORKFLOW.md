# Edge-exact deflattening workflow (remaining 12)

Goal: drive each of the 12 residual-root-localized functions to **either**
proven edge-exact deflattening **or** a rigorous proof that ≥1 edge is
irreducibly runtime-dependent. Both outcomes are valid completions. Never guess
an `unknown` target; never call a localized function fully deflattened.

This document is the reproducible procedure. It is grounded in fresh probe runs
(2026-07-26), not the older exploratory artifacts.

---

## RESULT (2026-07-26): 196 -> 198 edge-exact, real-F5 confirmed, 0 regressions

Implemented the **residual finite-state selector** (optimizer:
`_snapshot_residual_value_sets`, `_apply_residual_finite_selector`,
`_synthesize_state_load_from_store`, and an `allow_synth` gate on
`_apply_finite_state_selector_specialization`). It converts residual dispatcher
joins the excl-scoped passes leave behind, by (a) snapshotting each join's
finite state set on the *pristine* graph before rewriting tangles it
(unresolvable post-process), keyed by the stable state-store EA, and (b)
synthesizing a raw `ldx` load template for memory-slot state whose dispatcher
load is buried in a decode expression (`xdu(([x19+off]^k1)+k2)`).

Preflight (`mba.verify()`) flipped **4** of the 12 to edge-exact
(`0xCDCC, 0x3CF24, 0x7146C, 0x10A208`). But **real Hex-Rays F5 is the true
gate** — verify passing does *not* guarantee a cfunc:

| func | preflight | real F5 | verdict |
|---|---|---|---|
| `0xCDCC`   | edge-exact | 880 lines, no while(1), calls/subs preserved | ✅ shipped |
| `0x10A208` | edge-exact | 1457 lines, no while(1), 4/4 subs preserved  | ✅ shipped |
| `0x3CF24`  | edge-exact | **no cfunc** (verify ok, Hex-Rays refuses)   | ❌ kept localized |
| `0x7146C`  | edge-exact | degenerate: while(1), ~16KB vs 172KB          | ❌ kept localized |

So the pass is gated by `RESIDUAL_FINSEL_ALLOW = {0xCDCC, 0x10A208}` (the
real-F5-confirmed set). **Non-allowlisted functions are byte-identical to the
original transform** (`allow_synth=False`, empty snapshot -> the new pass is a
strict no-op). Regression-verified: all 208 preflight-pass, real F5 spot-checked
on the 2 flippers, both big residual functions, all 10 localized, and 196-set
controls — 0 failures. Live plugin reloaded with the change.

**Key lesson:** `mba.verify()` (the project's admission gate) is necessary but
**not sufficient** — it accepts microcode Hex-Rays cannot structure (`0x3CF24`).
Any future edge-exact work must gate on real F5, not preflight alone.

Drivers added: `dp_cff_join_dump.py` (residual join + finite-selector-decision
dump), `dp_cff_op_dump.py` (operand-level microcode), `dp_cff_finsel_trace.py`
(pass replay), `dp_cff_budget_test.py`, `dp_cff_preflight_all.py`,
`dp_cff_live_reload_f5.py`, `dp_cff_decompile_check.py`.

### Remaining frontier (still localized, honest)
- `0x3CF24`, `0x7146C`: edge-exact microcode is verify-valid but Hex-Rays-hostile
  — needs a *structuring-aware* fix (understand the no-cfunc / degeneration),
  not just more resolution. Testable quickly (`0x3CF24` decompiles in <1s).
- `0x2640C, 0x32968, 0x34550, 0x38620, 0x50E3C, 0x53D74, 0x7E1C8, 0x123294`:
  carry ≥1 `partial_map` (non-state finite value) or `unknown_runtime` edge; need
  the per-function proof from §5-A2 (over-approximation vs. encoded/decoy state)
  and, where provable, stack-slot store→load forwarding (§5-C).

---

## 0. Execution channel (MCP → IDA)

The `ida-multi-mcp` `py_eval` tool blocks `import` of non-IDA modules (a local
`lazy_import` shim allows only `ida_*`, `idaapi`, `idautils`, `idc`). Run the
file-based drivers through IDA's own script executor, which uses real imports:

```python
idaapi.IDAPython_ExecScript('<abs path>.py', {
    '__file__': '<abs path>.py', '__name__': '__main__',
    'DP_CFF_TARGETS': (0x50E3C,),
    'DP_CFF_OUTPUT':  '<abs out>.json',
})
```

Results are written to `DP_CFF_OUTPUT` and also printed to stdout. All drivers
reload the optimizer as an **isolated** module and copy the live cache, so the
live plugin state is never mutated (`live.ENABLED` is restored on exit).

> Shared-lock caveat: the MCP registry uses one `flock`
> (`~/.ida-mcp/instances.json.lock`, 5 s acquire timeout) across *all* IDA
> instances. If another session drives a different instance hard (100 % CPU),
> `py_eval` returns `FileLockTimeout` at routing time and never reaches IDA.
> This is contention, not a hang — verify with `lsof` on the lock file and
> `ps -o %cpu -p <other-ida-pid>`. Wait it out; do not kill other instances.

## 1. Drivers

| Script | Purpose |
|---|---|
| `dp_cff_edge_exact_probe.py` | Full residual proof: residual dispatcher preds, entry path, per-edge single value (`ConstantResolver`) + finite set (`ConstantSetResolver`), cause classification. LOCALIZE off. |
| `dp_cff_budget_test.py` | Fast preflight-only (no per-edge work). Knobs: `DP_CFF_MAX_SECONDS`, `DP_CFF_MAX_SELECTOR_CLONES`. Use to test starved passes on big functions. |
| `dp_cff_dev_preflight.py` | Existing edge-exact gate (`DP_CFF_LOCALIZE=False`). |
| `dp_cff_residual_probe.py` / `dp_cff_set_probe.py` | Existing deep residual / finite-set dumps. |

## 2. Acceptance gates (per function, LOCALIZE off)

1. `dispatcher_reachable == false`
2. `cleanup_applied || cleanup_deferred`
3. `error == ""`
4. `mba.verify()` passes (VERIFY_AFTER_REWRITE=True)
5. fresh F5 after `mark_cfunc_dirty` — non-empty, no failure

Only then move the function from *localized* to *edge-exact*.

## 3. Current landscape (fresh, LOCALIZE off)  →  `edge_exact_workflow/edge_exact_status.json`

Per-edge causes (corrected classifier; small-10 use the *pristine* view = full
flattened fan-in of each residual join; big-2 use the *post-process* view =
residual leftovers). `finite_selector_edges = 0` on all 12.

| func | view | EE? | joins | edges | mapped | split | partial | unknown | slot |
|---|---|---|---|---|---|---|---|---|---|
| 0x50E3C  | clean | no | 1 | 3  | 1  | 1 | 1 | 0 | SP,#0xC     |
| 0x123294 | clean | no | 1 | 2  | 0  | 1 | 0 | 1 | SP,#0xC     |
| 0x3CF24  | clean | no | 2 | 5  | 3  | 1 | 1 | 0 | X19,#0x1C   |
| 0x32968  | clean | no | 1 | 31 | 24 | 2 | 5 | 0 | X29,#-0x140 |
| 0x53D74  | clean | no | 1 | 3  | 1  | 1 | 1 | 0 | X19,#0x4    |
| 0xCDCC   | clean | no | 1 | 3  | 2  | 1 | 0 | 0 | X19,#0xC    |
| 0x2640C  | clean | no | 1 | 3  | 1  | 1 | 1 | 0 | X19,#0x14   |
| 0x38620  | clean | no | 3 | 13 | 4  | 7 | 2 | 0 | X19,#0x8    |
| 0x34550  | clean | no | 4 | 9  | 1  | 5 | 3 | 0 | X19,#0x1C   |
| 0x7E1C8  | clean | no | 1 | 5  | 1  | 3 | 1 | 0 | SP,#0x1C    |
| 0x7146C  | post  | no | 4 | 5  | 0  | 4 | 1 | 0 | X19,#0x28   |
| 0x10A208 | post  | no | 4 | 5  | 0  | 5 | 0 | 0 | X19,#0x4    |

Cause totals: **single_mapped=38, splittable=32, partial_map=16, unknown_runtime=1** (single_unmapped and runtime_load both collapse to 0 once the classifier checks state membership and uses the clean view).

**Tractability read:** 70/87 residual edges carry a *known* state (mapped or a
fully-mapped finite set) → tractable in principle. The frontier is 16
`partial_map` + 1 `unknown` = 17 edges. A function flips to edge-exact only when
**all** its edges resolve, so:
- **Cleanest flip candidates** (no partial/unknown edges): `0xCDCC`, `0x10A208`.
- **Likely irreducible** (genuine runtime edge): `0x123294`.
- **Frontier** (need per-function proof of the non-state set values):
  `0x32968` (5), `0x34550` (3), `0x38620` (2), and 1 each in `0x50E3C`,
  `0x3CF24`, `0x53D74`, `0x2640C`, `0x7E1C8`, `0x7146C`.

## 4. Root-cause findings

1. **The finite-state selector never fires (`finite_selector_edges=0` on all 12).**
   `_apply_finite_state_selector_specialization` (optimizer L2405) only converts
   a join when (a) an incoming predecessor is single-successor into the join, or
   (b) the *whole* join aggregates to one clean finite set. The residual
   splittable edges here come from **conditional (2-way) predecessors** that
   write distinct state constants on each arm before merging — the per-pred path
   is gated out (`predecessor.nsucc()!=1`, L2456), and the whole-join set is
   polluted by other unresolved incoming edges. This is handoff §3 verbatim:
   the missing **verifier-correct conditional-edge splitter**.

2. **Time budget matters only for the two big functions.** `0x7146C` (11157 ms)
   and `0x10A208` (10149 ms) hit `MAX_FUNCTION_SECONDS=10` — the selector-clone
   pass (pinned at `MAX_SELECTOR_CLONES=64`) consumes the budget, and the
   finite-selector loop breaks immediately on `time.monotonic() > deadline`
   (L2427). For the small functions (41–1508 ms) the budget is irrelevant, which
   proves the gate — not time — is the primary blocker.

3. **All 12 are memory-slot state machines** (`[X19+off]`, `[X29-off]`,
   `[SP+off]`). State is spilled to a frame slot and reloaded at the join;
   the dispatcher compares the reload. Register-oriented resolution is why some
   edges stay `unknown` across calls.

4. **Classifier corrected — most edges carry known states.** Two probe fixes:
   (a) the pristine two-graph view (identify residual joins on the processed
   graph by state-store EA, classify their edges on an unmutated graph); (b) a
   membership check so a single resolved value that *is* a state is labelled
   `single_value_mapped`, not `unmapped`. After both, `single_unmapped` and
   `runtime_load` collapse to 0 and 70/87 residual edges are known states. The
   remaining frontier is 16 `partial_map` (a finite set with ≥1 value not in the
   state map) + 1 `unknown`. **Open per-function question:** are the non-state
   `partial_map` values (a) `ConstantSetResolver` over-approximation across a
   path not actually taken, or (b) genuinely encoded/decoy states the dispatcher
   transforms before comparing? This is the gate on whether the frontier
   functions can flip. Resolve by dumping the offending predecessor's slice
   (e.g. `0x53D74` join 198 pred 196 → `{0x7f055680, 0xf54882f9}`).

5. **Residual joins carry secondary side-effect stores.** e.g. `0x53D74`
   join 198 is `stx w9,[x19+4]; stx x8,[x19+0x30]; goto dispatcher` — the state
   store *plus* a second store to `[x19+0x30]`. Any splitter/specializer must
   copy the **whole** join body (both stores) onto each split edge, never just
   the state store. `_specialize_edge` / `_copy_block_body_before_terminal`
   already copy the body; a new conditional-edge splitter must do the same and
   `mba.verify()` after each rewrite.

## 5. Plan to finish (ordered, proven vs. hypothesized)

**Phase A — cheap confirmations (small functions, no hang risk):**
- A1. ✅ DONE — probe fixed (pristine two-graph view + state-membership check);
  causes re-run for the 10 light functions. Result: 70/87 edges carry known
  states; frontier = 16 `partial_map` + 1 `unknown` (see §3, §4).
- A2. Per-function proof of the `partial_map` non-state set values (finding #4
  open question) for the frontier functions — dump the offending predecessor's
  backward slice; decide over-approximation vs. encoded/decoy state.
- A3. Confirm the finite-selector gate directly: instrument the `continue`s in
  `_apply_finite_state_selector_specialization` (L2461 / L2493 / L2552) on
  `0x53D74` to prove `predecessor.nsucc()!=1` (conditional pred) is the skip.

**Phase B — the conditional-edge splitter (handoff §3, the main lever).**
Start with the two clean candidates that have **no** `partial_map`/`unknown`
edges: `0xCDCC` (smallest: 1 split + 2 mapped) and `0x10A208` (all 5 splittable).
The splitter must:
- Extend `_apply_finite_state_selector_specialization` (or add a sibling) to
  split the **branch** and **fallthrough** edges of a 2-way predecessor into the
  join, each carrying its proven constant, emitting a verifier-correct trampoline
  and preserving Hex-Rays physical fallthrough order. Update `predset/succset`,
  block types, blockrefs; `mba.verify()` after **every** experimental rewrite.
  Expected to clear most of the 17 splittable edges (→ `0x10A208`, `0x7146C`,
  `0x38620`, and one edge each in `0x50E3C`, `0x3CF24`, `0x53D74`).

**Phase C — ConstantSetResolver improvements (handoff §2):**
- Stack-slot store→load forwarding across the CFG (these are memory state
  machines), path constraints for `m_jcnd..m_jle`, exact call-clobber metadata
  (`mcallinfo_t.spoiled`), and a ban on assuming caller-saved survival across
  unknown imports. Targets the `unknown_runtime` edges that are actually provable
  via memory forwarding.

**Phase D — the two heavy functions (`0x7146C`, `0x10A208`):**
- Run experiments **headless** (`dp_cff_headless_validate.py` / `_batch.py`) so a
  bad transform raises instead of popping a modal dialog. Test raising
  `MAX_FUNCTION_SECONDS` (not the clone cap) *per-function*, and/or running the
  finite-selector before the clone budget is spent. Never lift
  `MAX_SELECTOR_CLONES` globally without a perf test (handoff §5).

**Phase E — irreducible residue:**
- Whatever survives Phases B–D with genuine `runtime_load` / cross-call `unknown`
  state (at minimum `0xCDCC`, and edges in `0x50E3C`, `0x123294`, `0x32968`)
  stays on residual-root localization. Emit the per-function residual proof
  (`residual_predecessors` in the probe output) as the documented justification.

After each function flips to edge-exact: regenerate its F5, then at the end
regenerate the 208 corpus, recompute the manifest SHA-256, and update
`validation_fullready_summary.json` (`edge_exact` count), `VALIDATION.md`,
`README.md`, `NEXT_CHAT_HANDOFF.md`.

## 6. Hard constraints (unchanged)

- microcode only; never patch Mach-O for F5.
- never guess an `unknown` target; F5 success ≠ full deflat; `full_ready` ≠ `edge_exact`.
- never drop join/bridge side effects.
- invalidate the cfunc cache after any type-metadata change.
- macOS case-insensitive FS: `0x7146C_*.c` and `0x7146c_*.c` collide.
