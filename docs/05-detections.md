# Detections

Complete inventory, verified by a reachability audit ([12-coverage.md](12-coverage.md))
and, for everything that can run in an emulator, by the Chomper bench
([11-test-bench.md](11-test-bench.md)). Columns: threat flag bit → report code,
telemetry event id, scheduler, config gate, reaction in this build.

```mermaid
mindmap
  root((ios_runtime<br/>detections))
    Jailbreak
      14 paths · raw access
      8 dirs · raw access
      mounts · md0 · apfs · sealed snapshot · extra root
      /var/jb · Dopamine jbserver XPC
      /private/preboot layout
      AMFI sysctl OID order
      bundle owned by root
      localhost bind 49152
      tweak timing lh: / cy:
    Emulator / VM
      preboot layout
      L2 cache size
      isiOSAppOnMac
      /Users/ home
      no Metal device
      VPHONE600AP / vresearch1
      apticket.der
      IOKit VirtIO · ParavirtGPU · vphone
    Developer mode
      libc sysctlbyname
      raw syscall 274
    Debugger
      P_TRACED
      HW breakpoints / watchpoints
      BRK on dyld notifier
      csops CS_DEBUGGED
      get-task-allow
    Hooks & injection
      non-pthread loader thread
      memory trampoline signatures
      Dobby symbols
      exit prologue watch
      dladdr / exit / task_info trampolines
    Integrity
      cryptid == 0
      HMAC of bundle __text
      resource checksums
    Camera / KYC
      AVCapture swizzle snapshot
      AVCapture inline hooks
      photo JPEG / ICC check
    Environment
      IORegistry ID statistics
    Network (off)
      CT-verified TLS probe
      SPKI pinning
      proxy / VPN
```

## Flag → code map (`rasp_report_threat`, `0x7D5A0`)

| Bits | Code | Meaning |
|---|---|---|
| `0x2A0` (`0x20`/`0x80`/`0x200`) | 750 | bundle tamper (code HMAC `0x80`, resources `0x200`) |
| `0x100` | 751 | code integrity / hooked libc |
| `0x40` | 752 | debugger |
| `0x02` | 754 | emulator / VM |
| `0x10` | 773 | unencrypted (re-signed) main executable |
| `0x0C` (`0x4`/`0x8`) | 761 | jailbreak file check |
| `0x400` | 796 | developer mode |
| `0x800` | 797 | jailbreak (aggregated) |
| `0x1000` | 798 | hooking |
| `0x2000` | 799 | Frida / injection |
| `0x4000` | 4096 | soft / catch-all |

"iOS 14" in the code means iOS 16. `rasp_is_ios14()` tests
`kern.osversion` starting with `"20"`, which matches iOS 16 build numbers (and
macOS 11). Several checks enforce only on that branch.

## Jailbreak (gate: tag `0x08` = on, startup)

| Id | Function | Technique / indicators | Flag→code | Evt | Reaction |
|---|---|---|---|---|---|
| JB-01 | `0x9E200` | raw `access` (33): Cydia.app, MobileSubstrate.dylib, WinterBoard.app, blackra1n.app, Icy.app, MxTube.app, RockApp.app, IntelliScreen.app, FakeCarrier.app, SBSetttings.app, `com.saurik.Cydia.Startup.plist`, `com.ikey.bbot.plist`, `/private/var/tmp/cydia.log`, `/var/log/syslog` | 0x4 → 761 | 49 | separate observe-only report |
| JB-02 | `0xA17D4` | raw `access`: `/private/var/lib/cydia/`, `/var/lib/cydia/`, `/usr/libexec/cydia/`, `/private/var/lib/apt/`, `/var/lib/apt/`, `/var/cache/apt/`, `/private/var/stash/`, `/private/var/mobileLibrary/SBSettingsThemes/` | 0x4 → 761 | 50 | observe-only report |
| JB-03 | `0xA368C` | `lstat` symlink test on `/Applications` and 6 `/var/stash/…` paths | 0x8 → 761 | 52 | dead code (`st_mode` only tested on the error path) |
| JB-04 | `0x1023B4` | `getfsstat`: root fs from `/dev/md0` | 0x800 → 797 | 34 | aggregated |
| JB-05 | `0x102C04` | root fs type ≠ `apfs` | 0x800 → 797 | 35 | aggregated |
| JB-06 | `0x10355C` | root not the sealed `com.apple.os.update…` snapshot | 0x800 → 797 | 36 | aggregated |
| JB-07 | `0x103D6C` | more than one mount on `/` | 0x800 → 797 | 37 | aggregated |
| JB-08 | `0x104780` | `access("/var/jb")` (rootless) | 0x800 → 797 | 38 | aggregated |
| JB-10 | `0x104A24` | XPC to launchd jbserver (`mach_ports_lookup()[0]`), `jb-domain:1, action:1` → reply has `root-path` ⇒ Dopamine | 0x800 → 797 | 40 | aggregated |
| JB-11 | `0x106CCC` | raw `getfsstat64`(347) → `/private/preboot/<hash>`, `stat64`(338) + `access`(33) on `usr`, `private`, `AppleInternal`, `System`, `LocalPolicy.cryptex1.img4`; hit if link count ≠ 2 + entries (extra `jb-XXXX`) | 0x800 → 797 | 41 | aggregated |
| JB-12 | `0x1059D4` | raw `__sysctl({0,3})` name→OID for `launch_constraints_enforced` < `launch_env_logging` < `developer_mode_status` < `developer_mode_resolved` (iOS 16+) | 0x800 → 797 | 53 | aggregated |
| JB-13 | `0x101AC8` | raw `stat64` on bundle dir: uid or gid == 0 | 0x800 → 797 | 113 | aggregated |
| JB-14 | `0x10959C` | `bind(127.0.0.1:49152)` succeeds (iOS 16 branch only) | 0x4000 → 4096 | 48 | report |
| JB-15 | `0x108AF8` | timing: median of 30 `bootstrap_look_up` for `<bundle-id>` vs `lh:<id>` (libhooker) / `cy:<id>` (Substrate), `CNTPCT_EL0`; > 2.2× ⇒ hit; once on the 2 s tick | 797 (explicit) | 114 | enforce (wipe) on iOS 16, else report |
| ENV-01 | `0x1A094` | IORegistry entry-ID statistics (iOS > 14): userspace-reboot pattern, IOSurface vs HID ordering (< iOS 17), Wi-Fi PCI `wlan` vs DriverKit `bcmwlan` gap > 199, kernel-vs-userclient p95 outlier (needs > 7 per group) | 0x4000 → 4096 / 797 | 116 / 128 / 129 | block screen (116) or report |

Aggregated reaction (dispatcher `0x3FF20`): any JB-04…13 hit ⇒ one event
listing all hits ⇒ block screen with 797 (or wipe if the block screen is off).

JB-09 (`0x104964`, `rasp_check_stub_disabled`, event slot 39) is compiled out
and always returns 0.

## Emulator / VM (gate: tag `0x06` = on, startup)

| Id | Function | Indicator | Evt | Reaction |
|---|---|---|---|---|
| EMU-01 | `0xFF168` | raw `getfsstat64` → preboot `<hash>/`; missing `private` / `AppleInternal` / `System` / `usr` | 3 | wipe |
| EMU-02 | `0xFC4B0` | `hw.l1icachesize`, `hw.l2cachesize` (L2 < ~1 MiB) | 4 | wipe |
| EMU-03 | `0xFC4B0` | `NSProcessInfo.isiOSAppOnMac` | 6 | wipe |
| EMU-04 | `0xFC4B0` | Documents path has prefix `/Users/` | 7 | wipe |
| EMU-05 | `0xFC4B0` | `MTLCreateSystemDefaultDevice() == nil` | 8 | wipe |
| EMU-06 | `0x100E00` | raw `sysctlbyname`(274): `hw.model == VPHONE600AP`, `hw.platform == vresearch1` | 120 | block 754 |
| EMU-07 | `0x101714` | `/private/var/hardware/FactoryData/System/Library/Caches/apticket.der` accessible (`R_OK`) | 121 | block 754 |
| EMU-08 | `0x11418` | IOKit: `IODeviceTree` `model`/`compatible` ∋ VPhone, vphone600, vresearch101ap, iPhone99,11, AppleVirtualPlatform, ComputeModule; IOService classes VirtIO*, AppleParavirtGPU*, VZPL011SerialPort… | 130 | block 754 |

All set flag `0x2` → 754 and API bit `emulator`.

## Developer mode (code 796)

| Id | Function | Technique | Notes |
|---|---|---|---|
| DEV-01 | `0x9CB50` | libc `sysctlbyname("security.mac.amfi.developer_mode_status")` | iOS 16+; ENOENT on iOS 16 is itself a hit |
| DEV-02 | `0x9D46C` | same via raw syscall 274 (catches libc hooks) | |

Blocks only on the iOS 16 branch (tag `0x09`); tag `0x21` = 0 ⇒ report-only on
iOS 17+ in this build. Runs at startup and every 2 s.

## Debugger (code 752, always enforced, ignores observe-only)

| Id | Function | Technique | Evt | Scheduler |
|---|---|---|---|---|
| E1 | `0xA5354` | `sysctl(KERN_PROC_PID)` → `p_flag & P_TRACED` | 21 | startup + 2 s |
| E2 | `0xA5C00` | `thread_get_state(ARM_DEBUG_STATE64)` on every thread: any enabled BCR/WCR | 131 / 132 | startup + 2 s |
| E3 | `0x84170` | first instruction of the dyld notifier is `BRK #0` (lldb) | 17 / 33 | 0.1 s + dispatcher |
| E4 | bootstrap | raw `csops`: `CS_DEBUGGED` | - | silently aborts bootstrap |
| E5 | `0x9A788` | `get-task-allow = true` in main executable's code signature | 2 | startup |

## Hooks & injection

| Id | Function | Technique | Flag→code | Evt |
|---|---|---|---|---|
| E6 | `0x3D04C` | dyld add-image callback: image loaded by a thread with no pthread (Frida-style injection) | 0x2000 → 799 | 118 / 119 |
| E7 | `0x13F2D4` | scan first 256 B of every anonymous r-x region with 2 matchers (`off_1B4918`): Frida-like context-save thunk (`MRS`/`MSR` NZCV·FPCR + `BR X30`), `LDR Xn,#lit; BR Xn` trampoline | 0x2000 → 799 | 115 (2 s) |
| E8 | `0x1949C` | `dlsym(RTLD_DEFAULT)`: `DobbySymbolResolver`, `DobbyImportTableReplace`, `DobbyHook`, `DobbyCodePatch`, `DobbyInstrument`, `DobbyDestroy`, `DobbyGetVersion` | 798 | 117 (2 s) |
| INT-02 | `0x12EF50` | saved first instruction of `exit()` changed | 0x100 → 751 | 24 / 16 |
| INT-01 | `0x12F198` | `dladdr` / `exit` / `task_info` start with `LDR X16/X17; BR` or `ADRP; ADD; BR`; `dladdr(exit)` ∉ `libsystem_c.dylib`; `task_info` fails; any resolves below the shared-cache base (interposed) | 0x100 → 751 | 23 / 9 |

Not present anywhere: `ptrace`/`PT_DENY_ATTACH`, exception ports, `getppid`,
`isatty`, `DYLD_INSERT_LIBRARIES`, image-name blacklists, Frida port 27042,
Frida/Substrate strings, URL-scheme probes, provisioning-profile / team-id checks.

## Integrity & repackaging

| Id | Function | Technique | Flag→code | Evt |
|---|---|---|---|---|
| INT-03 | `0x9A384` | main executable `LC_ENCRYPTION_INFO(_64).cryptid == 0` (returns 1 = OK) | 0x10 → 773 | 22 |
| INT-05 | `0x109CAC` / `0x10BEB0` | HMAC-SHA256 of `__TEXT,__text` of every image under the bundle, set membership in tag 0x23 (18 tags), see [10-integrity-blob.md](10-integrity-blob.md) | 0x80 → 750 | 1 |
| INT-04 | `0x10C518` / `0x49E04` | Adler-32 of every bundle resource (skips `/_CodeSignature/`, `.lproj/`) snapshot at startup, compared every 2 s | 0x200 → 750 | 20 |
| INT-06 | `0x7F8A4` | one-shot `TASK_DYLD_INFO` image walk at startup: looks up `VTee.framework` and `ios_runtime` and checks a section value with `dp_find_section_by_hash` / `dp_read_section_value`; gated by tag `0x26` (off in this build) | - | - |

## Camera / KYC (InitFunc_1, fast monitor)

| Id | Function | Technique | Reaction |
|---|---|---|---|
| E10 | `0x36B2C` / `0x39B70` | snapshot of class ptr / selector / IMP for 17 entries on AVCaptureSession, VideoPreviewLayer, StillImageOutput, PhotoOutput, VideoDataOutput, MetadataOutput (lookup via `class_getInstanceMethod` / `class_getClassMethod`, so inherited IMPs count); any change ⇒ evt with the entry's id (54–83). On the real iOS 17.2.1 AVFCapture classes 9 entries hold AVFCapture IMPs, entry 64 (`-addSublayer:`) holds the inherited `-[CALayer addSublayer:]` (a CALayer swizzle trips it), entry 69 is the protector's own whitelisted IMP and 6 entries are nil and never checked (`-step:` and five delegate-protocol selectors) | iOS 16: 798 + wipe; else 4096 report |
| E11 | `0x3A8EC` | same entries start with `ADRP/ADD/LDR X16|X17,#8` + `BR X16|X17`; reported under the entry's id (bench: evt 80 and evt 54 over real AVFCapture prologues); unmodified arm64e prologues (`PACIBSP`) pass | iOS 16: 799 + wipe; else report |
| CAM-1 | `0x3ED84` → `0x21C44` | `-[AVCapturePhotoOutput capturePhotoWithSettings:delegate:]` swizzled at init; the delegate is wrapped in ForwardingProxy_C and every captured photo gets JPEG + ICC_PROFILE validation (no ICC → 0x2000, not JPEG → 0x5001, corrupted ICC tag data passes as 0x1000). Same results on the real AVFCapture class as on the fake one | 4096 report, evt 66 (delegate still called) |
| - | `dp_patch_target_image` | forces `FaceTecSDK.framework`'s `malloc` imports back to libSystem `malloc` | plumbing |

## Network module (present, disabled in this build)

See [08-network-module.md](08-network-module.md): CT-verified independent TLS
probe (policy A), SPKI pinning / bundled anchors / SecTrust (policy B),
proxy/VPN detection, hooks of `send`/`write`/`nw_endpoint_create_host`,
NSURLSession, WKWebView, NSURLConnection.

## UI / privacy (present, disabled: tag `0x14` = 0)

* refuses custom keyboards (`application:shouldAllowExtensionPointIdentifier:` vs `UIApplicationKeyboardExtensionPointIdentifier`)
* hides windows from screenshots / screen recording (`layer.disableUpdateMask = 0x12`, re-applied on key/visible notifications)
* screenshot / capture observers are empty: no detection, no report

## Schedulers

```mermaid
gantt
    title When checks run
    dateFormat X
    axisFormat %s
    section startup (dispatcher a1=1)
    JB battery + ENV-01 (tag 8)       :0, 1
    emulator (tag 6)                  :0, 1
    cryptid · get-task-allow          :0, 1
    code integrity · exit() · devmode · debugger :0, 1
    section fast tick · 0.1 s
    code integrity · exit()           :0, 10
    AVCapture snapshot + inline hooks :0, 10
    dyld notifier BRK                 :0, 10
    section slow tick · 2 s
    memory signatures (E7) · Dobby (E8) :0, 10
    dispatcher a1=0 · resources · bundle HMAC · devmode · debugger :0, 10
    tweak timing (once)               :2, 3
```
