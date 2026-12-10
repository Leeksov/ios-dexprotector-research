# White-box AES

Two functions, one table set (the decrypted `__content9`, 1 257 488 bytes,
pointer in `qword_1BCF10`) and therefore one key:

| | Function | Role |
|---|---|---|
| WB-1 | `sub_A6DA4(iv|0, in, out, n)` | AES-256-CBC decrypt; unwraps the section, string, ObjC and config keys |
| WB-2 | `sub_C4848(in, len, &out, &outlen, tables)` (~228 KB of code) | RFC 5649 key unwrap; KEK for `getJWT:` |

## Result

| Item | Value |
|---|---|
| AES-256 key | `d7b5297d7c092f5fbc2483ee9ebcce9df3025524d5f484883e6ab501f5f5aec0` |
| CBC IV (WB-1, arg0 = 0) | `773fc1a1d5a60a8c769a4e15c6c94c4e` (= tables[0:16]) |
| Input encoding | dense invertible 128×128 GF(2) matrix M ([`data/maps/wb_input_matrix_M.txt`](../data/maps/wb_input_matrix_M.txt)) |

```
WB-1:  P_i = AES256_Dec_K( M · C_i ) ⊕ C_{i-1}        C_{-1} = iv or tables[0:16]
WB-2:  RFC 5649 unwrap with block function W(x) = AES256_Dec_K(M · x)
```

All known pairs reproduce bit-for-bit:

| Input | Output (unwrapped key) | Used for |
|---|---|---|
| `0x1BCAF8` (16 B) | `4b7f9173f3e3247d9bee20455450d2be` | `__content7/8` ObjC names |
| `0x1BCB08` (16 B) | `3d280019ee426ca447f634377a118644` | `__content1` string pool |
| `0x1BCB48` (32 B) | `52cdcdf2912f305e1064a411006e513d` · `b41db3921cf08e1a85fb9b5700000000` | `__content11` config key + counter |
| `0x1BCAD9` (16 B) | `e5c81f3ac1f993bf982da8a23205fbdc` | Flutter Dart snapshot (InitFunc_7) |

## Table layout (Chow-style, nibble encodings)

```mermaid
flowchart LR
    IN["ciphertext block<br/>(pre-encoded: M⁻¹·c)"] --> T0["16 input tables<br/>byte → 128-bit<br/>(M + AddRoundKey K14)<br/>@0x10 + j·0x1000"]
    T0 --> X0["nibble XOR tables"]
    X0 --> R["13 rounds<br/>type II 8→32 (InvSubBytes, InvMixColumns, mixing bijection)<br/>type III 8→32 (remove bijection, re-encode)<br/>+ nibble XORs"]
    R --> FIN["16 final 8→8 tables<br/>InvSubBytes · InvShiftRows · K0<br/>output decoding @0x96000"]
    FIN --> CBC["⊕ IV / previous C"]
    CBC --> OUT["plaintext"]
```

13 InvMixColumns rounds + final = 14 rounds ⇒ AES-256, decrypt direction,
equivalent inverse cipher.

## Why a standard DFA fails, and what worked

```mermaid
flowchart TB
    P1["DFA on raw output"] -->|"output is ⊕ IV"| X1["recovers K0 ⊕ IV"]
    P2["AES-128 key-schedule check"] -->|"AES-256: K0 is half the key"| X2["never matches"]
    P3["AES_Dec_K(c) == WB(c)?"] -->|"input matrix M"| X3["never matches"]
    S["fix"] --> S1["strip IV"]
    S --> S2["table-fault DFA round 12 → K0<br/>peel round → DFA round 11 → K1<br/>round 10 = schedule(K0‖K1), matches"]
    S --> S3["E(x)=AES_Enc_K(WB(x)⊕IV) is linear<br/>→ query 128 unit vectors → M"]
```

Fault model: replace type-II table *j* of round *r* with `T'(x) = T(x ⊕ δ)`,
a byte fault before InvMixColumns. Round-12 faults hit the InvShiftRows
diagonals, confirming the direction; Piret–Quisquater on IV-stripped outputs.

## JWE

`rasp_jwe_build` calls `sub_C4848(0x1BC8F8, 0x50, …)`. The KEK is the key above
through `W`, but the 80 bytes at `0x1BC8F8` are an unfilled placeholder
(`1f1f1f1f 2f2f2f2f … 8d8d8d8d`): no writers, the AIV check fails, `getJWT:`
returns nothing usable in this build.

Reproduce (≈3 min):

```bash
python3 tools/whitebox/wb_extract.py "$DP_BIN" data/decrypted/content9_l1.bin
```

Model / unwrap offline: [`tools/whitebox/wbmodel.py`](../tools/whitebox/wbmodel.py) ·
keys: [`data/maps/wb_keys.json`](../data/maps/wb_keys.json).
