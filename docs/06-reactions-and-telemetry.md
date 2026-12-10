# Reactions & telemetry

## From detection to reaction

```mermaid
flowchart TB
    D["detector"] -->|"g_rasp_threat_flags |= bit"| F[("threat flags")]
    D -->|"g_rasp_api_state_bits |= bit"| API[("RtcStatus bits")]
    D -->|"event id + data"| E["rasp_evt_* (protobuf event)"]
    F --> R["rasp_report_threat(evt, enforce)<br/>0x7D5A0 · flags → code · clear flags"]
    E --> R
    R -->|"enforce"| SE["sink 0x195200"]
    R -->|"observe (tag 0x15)"| SO["sink 0x193E90"]
    SE --> Q[("persistent queue<br/>Library/.dexp-queue, pb-*.pb")]
    SO --> Q
    R -->|"reaction"| SEAL["rasp_evt_seal 0x1475B0<br/>(X25519 ECIES, crash blob)"]
    Q --> NET["worker pthreads → HTTPS POST<br/>aws-gate.licelus.com:9443/api/send"]
    SEAL --> CH{"tag 0x0a<br/>block screen?"}
    CH -->|yes| BS["rasp_react_show_block_screen 0x2E0F0<br/>UIApplicationMain with own delegate<br/>'Security Alert' + QR(code)"]
    CH -->|no| WIPE["rasp_react_wipe_app_container 0x140640<br/>chmod · truncate · rename · zero times · unlink<br/>every file under $HOME"]
```

| Config | Value here | Effect |
|---|---|---|
| tag `0x15` observe-only | 0 | enforcement on |
| tag `0x0a` block screen | 1 | aggregated JB / VM hits show the block screen |
| debugger, integrity, hooks (iOS 16) | - | always seal + wipe, ignore observe-only |

Each stage of `rasp_main_check_dispatcher` writes one byte of a function
pointer (`g_rasp_cfi_fnptr`) that is called at the end. If a stage is skipped,
the pointer is incomplete and the call crashes the process.

Explicit-code reports (797/798/799 via `rasp_report_threat_code`,
`0x7D2B4`) don't set the last-error code, so a following wipe sees 0.

## Block screen

`+[sq3Z5_gsqFbeOo3YkgkI3s1IaE load]` (`0x33B80`) finds the host's
`UIApplicationDelegate` (main bundle, not the protector's own class) and swaps
`application:didFinishLaunchingWithOptions:` with
`dxp_swizzled_application:…` (`0x349D4`), keeping the original as
`application:dxp_original_didFinishLaunchingWithOptions:`. On a block it calls
the private `_removeSessionFromSessionSet:` for every scene session (iOS 13+)
and runs `UIApplicationMain` with the protector's delegate, showing
*"This device does not meet the security standards…"* and a QR code with the
error code. Selectors seen: `DXP_showDesignedCrashInfo:`,
`DXP_showOurDesignedCrashInfo:`, `showRootedQuestion:`, `DXP_openTwitter`.

## Telemetry pipeline

```mermaid
sequenceDiagram
    autonumber
    participant Det as detector
    participant Rep as rasp_report_threat
    participant Env as envelope (0x194544)
    participant Q as queue (Library/.dexp-queue)
    participant W as worker pthread
    participant S as aws-gate.licelus.com:9443
    Det->>Rep: event(id, data), enforce?
    Rep->>Rep: dedup · flags→code
    Rep->>Env: bundle id · fingerprint · uname · "Version %s (Build %s)" · ISO time
    Env->>Q: protobuf incident pb-*.pb (plain, MD5 trailer)
    loop retry with dpat.* counters
        W->>Q: batch
        W->>S: POST /api/send (HMAC-SHA256 with the API token, app UUID)
        S-->>W: HTTP status → dpat.previous_http_status
    end
```

Wire format, queue files, HTTP request, retry logic and the sealed crash blob
are documented in [15-telemetry-format.md](15-telemetry-format.md).

Storage under `$HOME/Library`: `.dexp-queue`, `.dexp-queue.s`, `.dexp-ll`,
`pb-*.pb`, `.incidents.q/.r`, `version`, `.iuid0xdd/0xde`; counters
`dpat.first_time`, `dpat.queue_size`, `dpat.idx`, `dpat.previous_http_status`,
`dpat.this_time`, `dpat.batch_time`, `dpat.try_count`, `dpat.previous_error`.

Transport config (`sub_191074`, from InitFunc_2):

| Item | Value |
|---|---|
| endpoint | `https://aws-gate.licelus.com:9443/api/send` |
| API token | `bb3687395901ec5578cc43d61f8c74d113a0ab7a3d5958093c921391c545cd04` |
| SDK / build | `10.159` / `33817` |
| server key | EC secp256k1 public key |
| CT log list | `https://amdb.alice.licelus.com/ctloglist.env` |
| installation id | `dxpid` (CFPreferences, CFUUID on first run) |

## Public API: `RtcStatus`

A class built at runtime (`0x143AB8`) exposes the state bits to the host app:

| Property | Bit |
|---|---|
| `debugger` | `0x1` |
| `emulator` | `0x2` |
| `manualInstall` | `0x4` |
| `customFirmware` | `0x8` |
| `root` | `0x10` |
| `devMode` | `0x20` |
| `jailbreak` | `0x40` |
| `hook` | `0x80` |
| `rootCategory1` | `0x100` |

Plus `sessionId`, `linkUser:` and `getJWT:`.

### `getJWT:` attestation token

```mermaid
flowchart LR
    N["caller nonce"] --> C["claims<br/>{sid, nonce, iid=dxpid,<br/>iss=com.licel.dexprotector:…}"]
    R1["SecRandomCopyBytes(32) CEK"] --> G["AES-256-GCM<br/>(IV = random 12)"]
    C --> G
    KEK["KEK = WB-2 unwrap(0x1BC8F8)<br/>RFC 5649"] --> KW["AES key wrap(CEK)"]
    R1 --> KW
    G --> J["compact JWE<br/>header.encKey.iv.ct.tag"]
    KW --> J
    H["{alg:A256KW, enc:A256GCM,<br/>typ:JWT, kid:''}"] --> J
```

The white-box key is known (see [09-whitebox-aes.md](09-whitebox-aes.md)), but
in this build the wrapped KEK at `0x1BC8F8` is an unfilled placeholder
(`1f1f1f1f 2f2f2f2f … 8d8d8d8d`); the RFC 5649 integrity check fails and
`getJWT:` cannot produce a valid token. A build with a real blob would be
decryptable offline with `tools/whitebox/wbmodel.py`.
