# Architecture

`ios_runtime.framework` is the iOS runtime of DexProtector (Licel).
It is shipped inside the protected app (here: Revolut 10.159, build 33817; see
the Target section of the [README](../README.md#target)), linked by the main
executable, and does all of its work at load time and from background
timers. It exports nothing useful to the host app except a tiny ObjC status API.

| | |
|---|---|
| Format | Mach-O 64 dylib, ARM64, image base `0x0` |
| Build | `com.licel.dexprotector:20261106-202612031342` |
| Real imports | 7 (`dlopen`, `dlsym`, `malloc`, `mmap`, `pread`, `read`, `__tlv_bootstrap`) |
| Runtime-bound imports | 247 GOT slots, filled by the protector's own binder |
| Constructors | 10 (`__mod_init_func`) |
| `__interpose` | 4 (`read`, `pread`, `mmap`, `malloc`) |
| Functions | 2 111 (1 148 reachable, 814 of them library code) |
| Statically linked | mbedTLS 3.x, Licel "Alice" telemetry SDK, two white-box AES |

## Big picture

```mermaid
flowchart TB
    subgraph HOST["Host app process"]
        DYLD["dyld"] -->|maps| RT
        APP["Host app code"] -.->|"RtcStatus API (optional)"| API

        subgraph RT["ios_runtime.framework"]
            direction TB
            IP["__interpose<br/>read · pread · mmap · malloc"]
            BOOT["dp_bootstrap_lazy_init<br/>(first malloc)"]
            INIT["10 constructors<br/>InitFunc_0 … InitFunc_9"]
            DISP["rasp_main_check_dispatcher"]
            FAST["fast monitor · 0.1 s"]
            SLOW["slow monitor · 2 s"]
            DET["42 detectors"]
            FLAGS[("g_rasp_threat_flags")]
            REACT["reactions<br/>block screen · container wipe"]
            TEL["telemetry<br/>sealed events → licelus.com"]
            API["RtcStatus (runtime ObjC class)"]
        end
    end

    IP -->|"first malloc()"| BOOT
    BOOT -->|"decrypt sections<br/>bind GOT<br/>decode ObjC names"| INIT
    INIT --> DISP
    INIT --> FAST
    INIT --> SLOW
    SLOW --> DISP
    DISP --> DET
    FAST --> DET
    DET --> FLAGS
    FLAGS --> REACT
    FLAGS --> TEL
    FLAGS --> API
    IP -->|"transparent decrypt<br/>of protected files"| APP
```

## Layers

```mermaid
flowchart LR
    A["Obfuscation<br/>CFF · constant tables<br/>decoy strings · hex ObjC<br/>runtime GOT"] --> B["Crypto<br/>HKDF(__text) → AES-GCM<br/>white-box AES-256<br/>AES-CTR sections"]
    B --> C["Bootstrap<br/>interpose malloc<br/>anti-emulation<br/>own binder"]
    C --> D["Detection<br/>JB · debugger · hooks<br/>emulator · integrity<br/>camera · network"]
    D --> E["Response<br/>flags → codes<br/>block / wipe<br/>sealed telemetry"]
```

| Layer | Doc |
|---|---|
| Bootstrap & anti-emulation | [02-bootstrap.md](02-bootstrap.md) |
| Crypto & virtual sections | [03-crypto.md](03-crypto.md) |
| Obfuscation | [04-obfuscation.md](04-obfuscation.md) |
| Detections | [05-detections.md](05-detections.md) |
| Reactions & telemetry | [06-reactions-and-telemetry.md](06-reactions-and-telemetry.md) |
| Runtime config | [07-config.md](07-config.md) |
| Network module | [08-network-module.md](08-network-module.md) |
| White-box AES | [09-whitebox-aes.md](09-whitebox-aes.md) |
| Bundle code-integrity blob | [10-integrity-blob.md](10-integrity-blob.md) |
| Chomper test bench | [11-test-bench.md](11-test-bench.md) |
| Coverage audit | [12-coverage.md](12-coverage.md) |
| Tooling & workflow | [13-tooling-and-workflow.md](13-tooling-and-workflow.md) |
| Host app integration | [14-host-integration.md](14-host-integration.md) |

## Constructors

| # | Address | What it does |
|---|---|---|
| 0 | `0x3CFAC` | registers a dyld add-image callback (`sub_3D04C`): images loaded from a non-pthread thread → Frida/injection (799) |
| 1 | `0x36308` | swizzles `AVCapturePhotoOutput -capturePhotoWithSettings:delegate:`, wraps the delegate in a forwarding proxy, validates JPEG/ICC of every photo |
| 2 | `0x3F43C` | core: config, protected-file table, RtcStatus class, telemetry init, `rasp_main_check_dispatcher(1)`, starts monitors |
| 3 | `0x48758` | fast monitor setup |
| 4 | `0x48884` | slow monitor setup |
| 5 | `0x754AC` | React-Native `sourceURLForBridge:` redirect (tag 0x13, off) |
| 6 | `0x75A74` | WebView JS-prompt secret bridge (tag 0x12, off) |
| 7 | `0x76CAC` | Flutter: rebinds `dlsym` to decrypt the Dart snapshot (tag 0x22, off) |
| 8 | `0x15A6A0` | telemetry SDK |
| 9 | `0x199E38` | telemetry SDK |

Plus ObjC `+load` methods (5 non-lazy classes, 1 category), for example the
app-delegate `+load` (`0x33B80`) that hooks the host's
`application:didFinishLaunchingWithOptions:` for the block screen, and
`NSUserDefaults(DXPSwizzling)` (moves defaults into the Keychain, tag 0x20, off).
