# Bundle code-integrity blob (tag `0x23`)

Check: `rasp_check_bundle_image_text_hash` (`0x109CAC` → `0x10BEB0`), every 2 s.
Mismatch ⇒ flag `0x80` → 750, event 1, seal + container wipe.
All 18 entries are reproduced byte-for-byte from the real app bundle by
[`tools/decrypt/verify_blob23.py`](../tools/decrypt/verify_blob23.py).

## Layout

576 bytes = 18 × 32-byte HMAC-SHA256 tags. No header, no names, no offsets;
the check is *set membership* (`memcmp` against every entry), so order does not
matter.

| # | Image |
|---|---|
| 0–11 | `Frameworks/*.framework/*` (ios_runtime is #5) |
| 12–16 | the 5 app extensions (`PlugIns/*.appex`) |
| 17 | main executable |

## Algorithm

```mermaid
flowchart TB
    subgraph KEY["key derivation"]
        SALT[("salt @0x1BCB18")] --> HK["HKDF-SHA256<br/>info = 'X' (0x58), L = 16"]
        OWN[("ios_runtime __TEXT,__text<br/>in memory (addr + slide)")] --> HK
        HK --> K["HMAC key"]
    end
    subgraph EACH["for each dyld image"]
        I["image path"] --> F1{"starts with<br/>standardized bundlePath?"}
        F1 -- no --> SKIP(["skip"])
        F1 -- yes --> F2{"path contains an entry<br/>of tag 0x27 (empty)?"}
        F2 -- yes --> SKIP
        F2 -- no --> F3{"sub_139D2C<br/>(no __content12 marker)"}
        F3 --> H["HMAC-SHA256(K, __TEXT,__text)<br/>one shot, no chunking"]
        H --> M{"tag ∈ blob?"}
        M -- yes --> OK(["ok"])
        M -- no --> BAD(["0x80 → 750 · evt 1 · seal · wipe"])
    end
    K --> H
```

Consequences:

* Patching ios_runtime makes every tag fail, because its own `__text` is the HMAC key material.
* Covered: the `__text` section of every image inside the bundle.
  Not covered: `__stubs`, `__const`, `__cstring`, all DATA, anything outside the
  bundle, Watch app binaries (never loaded on the phone).
* arm64 `__text` has no rebases, so loaded bytes = file bytes for a decrypted
  (`cryptid 0`) IPA; an App-Store-encrypted copy can't be verified offline.
* Earlier "SHA-256 of `__text`" guesses failed because the digest is keyed.

Key for this build: `bd58f28be9e88e6812db570b2f22d137`.

```bash
python3 tools/decrypt/verify_blob23.py "$DP_BIN" "$DP_APP"
# → 18/18 blob entries reproduced
```
