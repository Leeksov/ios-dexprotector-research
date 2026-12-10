# Runtime config (`__content11`)

The protector's behaviour is driven by a TLV blob stored encrypted in
`__content11` (AES-128-CTR, key unwrapped by the white-box from `0x1BCB48`).
`dp_load_runtime_config` (`0x996E0`) decrypts it and `dp_parse_config_tlv`
(`0x93230`) fills a 200-byte struct at `0xBBF928`.

```
record := u8 tag | u32 LE length | value[length]
```

The parser accepts tags `0x01–0x19` and `0x20–0x29` (jump table `0x95754`)
and returns 0 only if every record is consumed exactly; the struct only latches
on 0 (`BBF9A1`). `+[ckHZ load]` (`0x60FFC`) calls the loader again, so the
struct is re-parsed from `__content11`; writing it directly is not enough to
change behaviour (see [08-network-module.md](08-network-module.md)).

```mermaid
flowchart LR
    C11[("__content11<br/>AES-CTR")] -->|"WB key 52cd… + ctr"| P["dp_load_runtime_config 0x996E0"]
    P --> T["dp_parse_config_tlv 0x93230"]
    T --> S[("cfg @0xBBF928<br/>200 bytes")]
    S --> D1["dispatcher gates<br/>(JB, VM, cryptid, devmode)"]
    S --> D2["reactions<br/>(block screen, observe-only)"]
    S --> D3["optional modules<br/>(network, UI, RN, WebView, Flutter)"]
    S --> D4["data<br/>(UUID, integrity blob, protected files)"]
```

## Tag map (this build)

| Tag | cfg | Value | Meaning | Consumer |
|---|---|---|---|---|
| `0x01` | `BBF928` | 1 | base / master | many |
| `0x02–0x05` | `BBF92C–2F` | 0,0,1,1 | no consumer | - |
| `0x06` | `BBF930` | 1 | emulator checks + reaction | `rasp_check_emulator` |
| `0x07` | `BBF932` | 1 | cryptid reaction | dispatcher |
| `0x08` | `BBF933` | 1 | jailbreak battery + env metrics | dispatcher |
| `0x09` | `BBF934` | 1 | devmode reaction on the "iOS 14" (= iOS 16) branch | dispatcher |
| `0x0a` | `BBF935` | 1 | block screen instead of silent wipe; installs AppDelegate swizzle | `0x33B80`, `0x2E0F0` |
| `0x0b` | `BBF936` | 0 | plain UIAlert vs designed screen ("rooted" alert → `Documents/agree.dxp`) | `+[mbF6… showAlertLogic:]` |
| `0x0c–0x0e` | `BBF937–39` | 1,0,1 | no consumer | - |
| `0x0f` | `BBF940` ptr | UUID | app / licence UUID | reports, policy B |
| `0x10` | `BBF948` | 0 | no consumer | - |
| `0x11` | `BBF949` | 0 | rebind `send()` → `rasp_hook_send` (network guard) | `+[ckHZ load]` |
| `0x12` | `BBF94A` | 0 | WebView JS-prompt secret bridge | InitFunc_6 |
| `0x13` | `BBF94B` | 0 | React Native `sourceURLForBridge:` redirect | InitFunc_5 |
| `0x14` | `BBF94C` | 0 | keyboard-extension block + screenshot/recording masking | `+[_WlZ… load]` |
| `0x15` | `BBF94D` | 0 | observe-only (0 = enforce) | most checks |
| `0x16–0x17` | `BBF94E–4F` | 0 | no consumer | - |
| `0x18` | `BBF950–978` | absent | network policy A (CT) | [08](08-network-module.md) |
| `0x19` | `BBF980–998` | absent | network policy B (pinning) | [08](08-network-module.md) |
| `0x20` | `BBF9A0` | 0 | NSUserDefaults → Keychain | `NSUserDefaults(DXPSwizzling)` |
| `0x21` | `BBF931` | 0 | devmode reaction (startup) | dispatcher |
| `0x22` | `BBF9A2` | 0 | rebind `write()` → `rasp_hook_write`; Flutter `dlsym` rebind | `+[ckHZ load]`, InitFunc_7 |
| `0x23` | `BBF9A8` ptr / len 576 | blob | bundle code HMAC set (18 × 32 B) | [10](10-integrity-blob.md) |
| `0x24` | `BBF9B8` ptr | `qdaqiCr` | WebView bridge prompt prefix | `sub_75D70` |
| `0x25` | `BBF9C0` ptr / len 198 | 2 entries | protected resource files (path + key) | `dp_init_protected_files` |
| `0x26` | `BBF9D0` | 0 | first-run image section check | dispatcher |
| `0x27` | `BBF9D8` ptr | empty | integrity exclusion list (substring) | `0x10BEB0` |
| `0x28` | `BBF9E8` | 0 | probe every resolved address: 0 = first `getaddrinfo` result only, 1 = up to 32 addresses, one worker thread each, first success wins (network) | `sub_52960` |
| `0x29` | `BBF9E9` | 1 | probe ClientHello cipher-suite table: 1 = list with DHE/PSK suites (`0x1A2670`), 0 = ECDHE/TLS 1.3 only (`0x1A26AA`); 15 suites sent either way; no effect on proxy use (network) | `0x679AC` |

Decoded plaintext: [`data/decrypted/content11.txt`](../data/decrypted/content11.txt).
A config with the network module enabled, built by
[`tools/netcfg/make_cfg.py`](../tools/netcfg/make_cfg.py):
[`data/decrypted/content11_network_enabled.bin`](../data/decrypted/content11_network_enabled.bin).
