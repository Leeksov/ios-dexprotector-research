# Crypto & virtual sections

Everything the protector needs at runtime (import names, strings, ObjC names,
config) lives in virtual sections inside `__DATA0,__content0`, protected by
a two-level scheme built on mbedTLS 3.x.

## Virtual section table (`0xBC0000`)

```
u32  size            = 0x2E4
u8   nonce8[8]       = 64 9e 72 4a 82 8d b4 b5      (CTR nonce for level 2)
...  entries of 0x2C bytes from +0x24:  { segname[16] "__DATAn", sectname[16] "__contentN", u64 addr, u32 size }
```

Sections are looked up by name hash `h = h*31 + c` over the 16-byte
zero-padded names (`dp_find_section_by_hash` for real Mach-O sections,
`dp_read_section_value` for this table).

| Section | Address | Size | On disk | Plaintext |
|---|---|---|---|---|
| `__content1` | `0xBC4000` | `0x8000` | AES-CTR (WB key #2) | real string pool, replaces `__content2` at runtime |
| `__content2` | `0xBCC000` | `0x8000` | letters-only decoy | overwritten by `__content1` |
| `__content7` | `0xBD4000` | `0x4426` | hex strings | ObjC selector/class/protocol names (AES-CTR per string) |
| `__content8` | `0xBDC000` | `0x2EA` | hex strings | more ObjC names |
| `__content10` | `0xBE0000` | `0x7320` | AES-128-GCM | import table (lib path + symbol) |
| `__content11` | `0xBE8000` | `0x3F6` | AES-CTR (WB key #3) | runtime config TLV |
| `__content9` | `0xBEC000` | `0x133030` | AES-128-GCM | 1.2 MB white-box AES tables |

## Key hierarchy

```mermaid
flowchart TB
    TEXT[("__TEXT,__text<br/>(file bytes, 0x8000 · 0x192D9C)")]
    SALT[("salt @0x1BCB18<br/>32 bytes")]

    TEXT --> HK["HKDF-SHA256<br/>sub_12B274 / sub_12CA8C"]
    SALT --> HK

    HK -- "info 0x44" --> K10["key c10"]
    HK -- "info 0x57" --> K9["key c9"]
    HK -- "info 0x58 'X'" --> KX["HMAC key<br/>(bundle integrity)"]

    K10 --> G10["AES-128-GCM<br/>dp_decrypt_section"] --> C10["__content10<br/>import table"]
    K9 --> G9["AES-128-GCM"] --> C9["__content9<br/>WB-AES tables"]

    C9 --> WB{{"white-box AES-256-CBC decrypt<br/>sub_A6DA4<br/>(key d7b5…aec0, input matrix M)"}}
    W1[("blob @0x1BCAF8")] --> WB
    W2[("blob @0x1BCB08")] --> WB
    W3[("blob @0x1BCB48")] --> WB
    W4[("blob @0x1BCAD9")] --> WB

    WB -- "4b7f…d2be" --> CTR78["AES-128-CTR<br/>tag 07/08 + index"] --> C78["__content7/8<br/>ObjC names"]
    WB -- "3d28…8644" --> CTR1["AES-128-CTR<br/>tag 01"] --> C1["__content1<br/>string pool"]
    WB -- "52cd…513d + ctr" --> CTR11["AES-128-CTR"] --> C11["__content11<br/>config TLV"]
    WB -- "e5c8…fbdc" --> FL["Flutter Dart snapshot<br/>(InitFunc_7, off)"]
    KX --> INT["HMAC-SHA256 of each<br/>bundle image __text"]
```

Every level-1 key is derived from the bytes of
`__text`. Patch one instruction of `ios_runtime` and the import table, the
white-box tables, the string pool, the ObjC names and the bundle HMAC key all
stop decrypting.

## Level 1: AES-128-GCM (`dp_decrypt_section`, `0x81EB8`)

```
blob   = u32 total | iv[12] | ciphertext[total - 0x1C] | tag[16]       (no AAD)
key    = HKDF-SHA256(salt=@0x1BCB18, ikm=__TEXT,__text, info=<1 byte>, L=16)
```

| info | Section | Key (this build) |
|---|---|---|
| `0x44` | `__content10` | `0c0a07a70ce79f7eefcafed8d9514dcc` |
| `0x57` | `__content9` | `76c93d8a010b513b27a469390d2e1c82` |
| `0x58` | bundle HMAC | `bd58f28be9e88e6812db570b2f22d137` |

## Level 2: white-box AES + AES-128-CTR

The decrypted `__content9` is not a payload: it is the 1 257 488-byte table set
of a white-box AES-256 (see [09-whitebox-aes.md](09-whitebox-aes.md)).
It unwraps constant blobs into AES-128 keys, used in CTR mode
(`sub_10F210` = `mbedtls_aes_setkey_enc`, `sub_10F5A8` = `mbedtls_aes_crypt_ctr`):

```
counter = nonce8 (@0xBC0004) | tag (1 byte) | index (3 bytes, big endian) | 00 00 00 00
```

| Target | Tag | Index | Key |
|---|---|---|---|
| `__content1` (whole section) | `01` | 0 | `3d280019ee426ca447f634377a118644` |
| `__content7` strings | `07` | string # | `4b7f9173f3e3247d9bee20455450d2be` |
| `__content8` strings | `08` | string # | same |
| `__content11` (`u32 BE len | ct`) | own counter | - | `52cdcdf2912f305e1064a411006e513d`, ctr `b41db3921cf08e1a85fb9b5700000000` |

## String decryption (`dp_string_decrypt`, `0x1352A4`)

The 384 call sites pass a blob from the pool at `0xBCC000`:

```
blob = u32 x | u32 y | ciphertext[n]
keystream: 32 ARX rounds per 8 bytes, keyed by an 8-dword table at 0xBD2956
```

On disk the pool (and the key table inside it) is the alphabetic decoy, so a
static run produces random bytes, and the routine looks like dead decoy code. At runtime `__content1` overwrites the pool, and the same routine
yields real strings. All 384 plaintexts:
[`data/maps/strings.tsv`](../data/maps/strings.tsv).

Static decryption of everything: [`tools/decrypt/static_decrypt.py`](../tools/decrypt/static_decrypt.py)
· ObjC names: [`tools/decrypt/objc_names.py`](../tools/decrypt/objc_names.py)
· decrypted outputs: [`data/decrypted/`](../data/decrypted/).

## Protected host files

`hook_read` / `hook_pread` / `hook_mmap` (and NSData/NSFileManager swizzles)
transparently decrypt files listed in config tag 0x25 (`g_protected_file_table`,
built by `dp_init_protected_files`). Path is resolved with
`fcntl(fd, F_GETPATH)`, the key looked up by `dp_lookup_protected_file`, and
bytes decrypted in place by `dp_file_decrypt_ctr` (offset-keyed CTR).

```mermaid
sequenceDiagram
    participant App
    participant H as hook_read
    participant L as libc read()
    App->>H: read(fd, buf, n)
    H->>L: read(fd, buf, n)
    L-->>H: ciphertext
    H->>H: fcntl(fd, F_GETPATH) + lseek(fd, 0, SEEK_CUR)
    H->>H: dp_lookup_protected_file(path) → key
    H->>H: dp_file_decrypt_ctr(buf, off, n, key)
    H-->>App: plaintext (errno preserved)
```
