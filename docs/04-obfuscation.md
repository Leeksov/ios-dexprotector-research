# Obfuscation

| Technique | Scale | Status |
|---|---|---|
| Control-flow flattening (OLLVM-style state machine) | ~640 functions | removed (584 by automation, the rest by trampolines / hand) |
| Stack constant tables (`t[i] = ~(s[i]-97)`) | 5 575 decode loops, 5 965 loads in 449 functions | folded to immediates, 5 389 loops killed |
| Runtime-bound imports with empty symbol names | 247 GOT slots | recovered by emulating the binder |
| Encrypted strings + decoy pool | 384 call sites | decrypted statically |
| Decoy `__objc_methname` / `__objc_classname` + hex names in `__content7/8` | 348 names | decoded statically |
| Direct syscalls (`SVC #0`), numbers computed at runtime | 40 sites, 12 functions | all numbers emulation-verified |
| Anti-emulation | 4 tricks | see [02-bootstrap.md](02-bootstrap.md) |
| Encrypted payloads | 7 virtual sections | see [03-crypto.md](03-crypto.md) |

## Control-flow flattening

```mermaid
flowchart LR
    subgraph BEFORE["Flattened"]
        P["prologue<br/>constants → callee-saved regs"] --> H{{"head<br/>LDR W8,[state]<br/>EOR W8,W8,Wk<br/>ADD W8,W8,Wa"}}
        H --> T["binary CMP/B.cond tree"]
        T --> B1["block 1"] & B2["block 2"] & B3["block 3"]
        B1 -- "STR #imm → state" --> H
        B2 -- "CSEL → state" --> H
        B3 -- "MOV W8 → shared tail → state" --> H
    end
    subgraph AFTER["Deflattened"]
        P2["prologue"] --> C1["block 1"] --> C2["block 2"]
        C2 -- "B.cond" --> C3["block 3"]
        C2 -- "B" --> C1
    end
    BEFORE ==> AFTER
```

Dispatcher variants observed: state on `SP`, on `X29`, on an `X19` frame copy;
transform `(s ^ K) + A` or `(s ^ K) - A`; shared "state-store tails"
(`SUB X9,X29,#k; STUR W8,[X9,#-0x100]; B head`); state written with `STP`
together with a real variable.

### Algorithm (`tools/ida/deflat.py` → `tools/ida/deflat2.py`)

```mermaid
flowchart TB
    A["find head<br/>LDR state + EOR/ADD, max in-flow"] --> B["dispatcher set<br/>pure CMP blocks on the state reg"]
    B --> C["emulate prologue (unicorn in IDA)<br/>snapshot regs/stack, learn slot address"]
    C --> D["walk back from head<br/>sources vs shared tails (connectors)"]
    D --> E["data-flow slice of the state value<br/>reaching defs: prologue const / same MOV everywhere / dispatcher-provided"]
    E --> F["emulate each source through the dispatcher<br/>CSEL → run twice with forced NZCV"]
    F --> G["rewrite suffix<br/>keep real instrs, relocate ADRP/BL,<br/>append B or B.cond+B (or trampoline)"]
    G --> H{"all edges<br/>recovered?"}
    H -- yes --> I["head := B first real block"]
    H -- no --> J["leave dispatcher in place<br/>(partial, still correct)"]
```

Safety rules that mattered:

* a target block that reads a dispatcher-clobbered register is not redirected
  unless the value is materialised in a trampoline;
* `STP state, realvar` only removes the state half (an early bug dropped real
  stores; 52 sites were repaired by `repair_stp.py`);
* a "head" must be a pure compare block leading into a tree of ≥ 3 blocks
  (a looser detector once overwrote 8 real blocks; reverted, see
  `data/idb/reverted_badheads.json`).

Result: 0 live dispatchers. `0x33B80` keeps one data-dependent branch
(class count), which is real control flow.

Before / after (`hook_malloc`):

```c
// before                                         // after
for (i = 272353482; ; i = 1603329880) {           void *hook_malloc(size_t size)
  while (1) {                                     {
    while ((i ^ 0x5934053E) + 49291355 > ...) {     if (g_bootstrap_done == 0)
      switch (i ^ 0x5934053E) {                       dp_bootstrap_lazy_init();
        case 493866710: sub_848C4(); ...            return malloc(size);
        ...                                       }
```

## Stack constant tables

Every function rebuilds small constants (0, 1, 2, 6, 8, 16, 24, 62, …) from
byte arrays on the stack, recomputing the whole table before each use:

```c
qmemcpy(v56, "``\\[O", 5);
for (i = 0; i < 9; ++i) *(&v58 + i) = ~(v56[i] - 97);   // repeated dozens of times
task_info(0xFEEDFACF, v64, ...);   if (v12 == v66) ...
```

`tools/ida/fold.py` emulates each function with full branch exploration,
records decode-loop outputs, rewrites each constant load to `MOVZ/MOVN`, and
removes loops whose tables are no longer read:

```c
task_info(0xFEEDFACF, 0x11u /*TASK_DYLD_INFO*/, v18, v19);  if (v5 == 2 /*MH_EXECUTE*/) ...
fcntl(fd, 50 /*F_GETPATH*/, buf);
```

## Decoys

```mermaid
flowchart LR
    subgraph DISK["On disk"]
        D1["__content2<br/>letters-only pool"]
        D2["__objc_methname / classname<br/>random letters, same length"]
        D3["__cstring<br/>random letters"]
        D4["dlsym(junk) in sub_8190<br/>dead branch"]
    end
    subgraph RUN["At runtime"]
        R1["pool := decrypt(__content1)"]
        R2["names := decrypt(hex in __content7/8)<br/>selrefs re-registered"]
    end
    D1 -.replaced by.-> R1
    D2 -.never referenced.-> R2
```

Every static string tool sees plausible-looking junk; the decryptor even
"works" on it and returns random bytes, which makes the real decryptor look like
dead code. Only the runtime swap reveals the truth.

## IDB deobfuscation log

All byte patches are logged in [`data/idb/patches.json`](../data/idb/patches.json)
(`{ea, old, new, kind, func}`, words are big-endian strings; write them back
as `int(new,16).to_bytes(4,'little')`):

| kind | entries | meaning |
|---|---|---|
| `fold` | 5 965 | table load → `MOVZ/MOVN` |
| `kill` | 3 735 | decode loop skipped (`B.EQ skip` → `B skip`) |
| `killmat` | 6 616 | loop replaced by its exit state |
| `cff` | 4 218 | CFF edge rewrites / trampolines |
| `compact` | 176 | dead preamble folding |
| `stpfix` | 162 | restored real stores |
| `manual` | 23 | hand-recovered edges |
