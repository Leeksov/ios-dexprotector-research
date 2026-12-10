# Legacy (v1)

The first iteration of this project, kept for reference. It targeted an older
DexProtector build and predates the full teardown in `docs/`.

| Path | Contents |
|---|---|
| `cff-deflattener/` | IDA 9.4 Hex-Rays microcode plugin that removes the CFF dispatcher at `MMAT_LOCOPT` (no binary patching), with batch/validation drivers |
| `tools/` | early offline helpers: `__content0` unpacker, syscall-number recovery by emulation, string extractor, Frida scripts for IAT/string dumps |
| `data/` | v1 syscall map and deflattener validation summaries |

The current tooling (`tools/`) supersedes these: CFF is removed by byte-level
patching driven by emulation, and all encrypted content is decrypted statically.
