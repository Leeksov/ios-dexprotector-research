# Chomper test bench

A [Chomper](https://github.com/sledgeh4w/chomper)-based harness that runs the
real `ios_runtime` end to end (bootstrap, all 10 constructors, fast and slow
monitor ticks) and lets each detector be triggered individually by injecting
one artifact. 134 scenarios; the clean controls produce no detections on
iOS 14.2.1, 16.4 and 17.4.

```mermaid
flowchart LR
    subgraph BENCH["tools/bench"]
        SC["scenarios.py<br/>134 scenarios"] --> EN["Env<br/>(files, sysctl, mounts, threads,<br/>IORegistry, ObjC classes, network)"]
        EN --> FK["fakes.py · netfakes.py ·<br/>netobjc.py · ctfake.py"]
        FK --> CH["Chomper (unicorn)<br/>+ iOS rootfs"]
        CH --> RT["ios_runtime<br/>(original bytes)"]
        RT --> HK["hooks: report_threat · sinks ·<br/>block screen · wipe · flags writes"]
        HK --> RP["report.py → results matrix"]
    end
    FS[("work/bench_fakefs/&lt;scenario&gt;<br/>virtual container")] --- FK
```

## Run

```bash
export DP_BIN=/path/to/ios_runtime        # target binary
export DP_ROOTFS=/path/to/rootfs/ios      # Chomper iOS rootfs
python3 tools/bench/bench.py --list
python3 tools/bench/bench.py --scenario jb_var_jb -v
python3 tools/bench/bench.py --all --jobs 8          # rebuilds the matrix
bash tools/bench/runnet.sh                           # network-module scenarios

# camera scenarios on the real AVFoundation (rav_*): build the overlay once
python3 tools/bench/realav.py --extract \
    ~/Library/Developer/Xcode/iOS\ DeviceSupport/<device>/Symbols /path/to/overlay
export DP_ROOTFS_EXTRA=/path/to/overlay
python3 tools/bench/bench.py --scenario rav_photo_noicc
```

## What the bench has to fake

| Need | How |
|---|---|
| bootstrap anti-emulation | `X10 = 1` after the exclusive-monitor probe; raw SVCs succeed; `csops` → `0x3301` |
| `task_info(TASK_DYLD_INFO)` | fake `dyld_all_image_infos`, own image within the first 64 entries (else the per-image decrypt is skipped) |
| imports | own `dlopen`/`dlsym` written into the module's GOT slots |
| main executable | fake Mach-O carrying `cryptid` and entitlements (`get-task-allow`) |
| OS version | rootfs is iOS 14.2.1; iOS 16/17 faked after the bootstrap |
| AVFoundation | `av_*` / `photo_*`: six fake AVCapture classes (`fakes.py`); `rav_*`: the real AVFCapture classes of an iOS 17.2.1 device build (`realav.py`, see [Real AVFoundation](#real-avfoundation)) |
| IOKit | fake IORegistry (entry IDs, classes, `IODeviceTree` properties) |
| network | in-process Python TLS server (logs the probe ClientHello), fake CT logs/SCTs, SecTrust, proxy dicts, ifaddrs; `getaddrinfo` returns one or several addresses, connects can be refused per address |
| URL loading APIs | `WKWebView` and `CAPWebViewDelegationHandler` registered (WebKit and Capacitor are not in the rootfs) and patched into the module's classrefs; rootfs `NSURLSessionTask` / `NSURLConnection` originals (`resume`, `cancel`, `start`, `sendAsynchronous…`, `sendSynchronous…`) replaced with recorders before `+load`; request, challenge, protection-space objects and completion blocks are bench objects; module blocks passed to `dispatch_async` run synchronously |
| safety | every write outside `work/bench_fakefs/` refused; wipe / block / report stubbed; real sockets refused |

## Scenario groups

| Group | Scenarios |
|---|---|
| control | `clean`, `clean_ios16`, `clean_ios17` |
| jailbreak | `jb_files`, `jb_dirs`, `jb_symlink*`, `jb_var_jb`, `jb_mount_md0`, `jb_rootfs_hfs`, `jb_rootfs_nosnap`, `jb_multi_root`, `jb_bundle_root`, `jb_amfi_oid`, `jb_preboot`, `jb_jbserver`, `jb_port_bind`, `jb_tweak_timing*` |
| debugger | `debugger_ptraced`, `debugger_hwbp`, `debugger_hwwp`, `debugger_brk_notifier`, `debugger_brk_late`, `debugger_get_task_allow`, `debugger_cs_debugged` |
| developer mode | `devmode`, `devmode_ios17`, `devmode_enoent_ios16` |
| emulator | `emulator_vphone`, `emulator_cache`, `emulator_nometal`, `emulator_mac_home`, `emulator_apticket`, `emulator_preboot`, `emulator_iokit` |
| integrity | `cryptid0`, `int_header`, `int_text`, `int_resource`, `int_resource_skipped`, `hook_exit_patch`, `hook_dladdr_inline` |
| hooks / injection | `hook_dobby`, `frida_thread`, `frida_memsig`, `hook_trampoline` |
| camera (fake classes) | `av_swizzle*`, `av_inline*`, `av_swizzle_photo`, `photo_clean`, `photo_noicc`, `photo_badicc`, `photo_notjpeg` |
| camera (real AVFCapture) | `rav_clean`, `rav_swizzle`, `rav_swizzle_cls`, `rav_swizzle_unmonitored`, `rav_swizzle_calayer`, `rav_inline`, `rav_inline_adrp`, `rav_swizzle_photo`, `rav_photo_clean`, `rav_photo_noicc`, `rav_photo_badicc`, `rav_photo_notjpeg`, `rav_swizzle_ios16`, `rav_inline_ios16` (14) |
| environment | `env_userspace_reboot`, `env_uc_reorder`, `env_wlan_respawn`, `env_uc_outlier_hit`, `env_uc_outlier_ctl` |
| network (fishhook paths, policies) | `netA_*`, `netB_*`, `netAB_ok`, `net_hooks` (26) |
| network (ObjC entry points) | `netO_resume_*`, `netO_web_*`, `netO_auth_*`, `netO_conn_async_*`, `netO_conn_sync_*`, `netO_conn_start_*` (20) |
| network (config tags) | `net28_off`, `net28_on`, `net28_on_allbad`, `net29_on`, `net29_off`, `net29_off_noproxy` (6) |

## Real AVFoundation

The `rav_*` scenarios repeat the camera checks (E10, E11, CAM-1) on the real
AVCapture classes instead of `fakes.py`. Source: the dylibs Xcode extracts from
the device dyld shared cache into `~/Library/Developer/Xcode/iOS DeviceSupport/
iPhone16,2 17.2.1 (21C66)/Symbols` (iOS 17.2.1, arm64e). No download is needed.
`realav.py --extract` copies the five files the bench reads into an overlay
(about 102 MB): `AVFoundation` (umbrella), `AVFCapture` (the AVCapture classes),
`libobjc.A.dylib` (its `__OBJC_RO` holds the shared selector strings and the
preattached method-list arrays), `QuartzCore` and `CameraUI` (superclass and
category owners). The overlay is read-only metadata; nothing in it is loaded by
Chomper's dyld model.

These files keep their shared-cache vmaddrs, have no bind or rebase info, store
pointers in slide-info v3 form and are linked against iOS 17 libraries, so they
cannot be loaded as modules on top of the iOS 14.2.1 rootfs. `realav.py`
therefore splits the work:

| Piece | Real | Bench-made |
|---|---|---|
| AVFCapture / AVFoundation bytes | all segments mapped at their original vmaddrs, byte for byte | data segments unrelocated (no binding); each image's `__LINKEDIT` moved to its own slot because every extracted image claims the same vmaddr |
| dyld view | both images in the image list, `dladdr` answers for them | - |
| classes | names, superclass chain (`NSObject`, `CALayer`, `AVCaptureOutput`), selector names, type encodings and method order decoded from the cache-optimized metadata; IMPs are the real code addresses (arm64e prologues starting with `PACIBSP`) | class objects created with `objc_allocateClassPair` / `class_addMethod` in the rootfs libobjc, not the cache's own `class_t` structures; no ivars, properties or protocols; the 10 category methods implemented in CameraUI (9 on `AVCaptureSession`, 1 on `AVCaptureOutput`) left out, as on a device where CameraUI is not loaded |
| code execution | none: every entry into AVFCapture `__TEXT` is logged and returns nil (only `+initialize` methods are reached) | the original `-[AVCapturePhotoOutput capturePhotoWithSettings:delegate:]` is redirected to a routine that sends `captureOutput:didFinishProcessingPhoto:error:` to the delegate it received |
| photo path objects | `AVCapturePhotoOutput` and `AVCapturePhotoSettings` instances of the real classes (`class_createInstance`, no `-init`) | the photo is `BenchAVCapturePhoto`, a subclass of the real `AVCapturePhoto` that overrides `-fileDataRepresentation` to return the test JPEG; the delegate is a bench class |
| environment | - | `CAObject_resolveInstanceMethod` answers NO: CALayer's `class_copyPropertyList` walk crashes in the emulated iOS 14.2.1 libobjc when E10 probes the absent `-[AVCaptureVideoPreviewLayer step:]` |

```mermaid
flowchart LR
    T["bench: capturePhotoWithSettings:delegate:<br/>on a real AVCapturePhotoOutput"] --> SW["rasp_swizzled_capturePhoto<br/>(installed by InitFunc_1)"]
    SW --> PX["delegate wrapped in<br/>ForwardingProxy_C"]
    PX --> OR["original real IMP 0x1A45E3254<br/>(redirected by the bench)"]
    OR --> CB["proxy receives<br/>didFinishProcessingPhoto"]
    CB --> IC["rasp_check_captured_photo_jpeg_icc"]
    CB --> DL["bench delegate called"]
```

What InitFunc_1's 17-entry snapshot table (`0x1BF810`, ids 54 to 83) holds after
start-up:

| id | entry | fake classes | real AVFCapture |
|---|---|---|---|
| 54-57 | `AVCaptureSession` `-startRunning`, `-stopRunning`, `-addInput:`, `-addOutput:` | fake IMP | AVFCapture IMP |
| 64 | `AVCaptureVideoPreviewLayer -addSublayer:` | fake IMP | inherited `-[CALayer addSublayer:]` (QuartzCore) |
| 65 | `AVCaptureVideoPreviewLayer -step:` | fake IMP | nil (no such method) |
| 67 | `AVCaptureStillImageOutput -captureStillImageAsynchronouslyFromConnection:completionHandler:` | fake IMP | AVFCapture IMP |
| 68 | `AVCaptureStillImageOutput +jpegStillImageNSDataRepresentation:` | nil (fake registers it as an instance method) | AVFCapture IMP |
| 69 | `AVCapturePhotoOutput -capturePhotoWithSettings:delegate:` | protector IMP `0x366F4` (whitelisted) | protector IMP `0x366F4` (whitelisted) |
| 70 | `AVCapturePhotoOutput +JPEGPhotoDataRepresentationForJPEGSampleBuffer:previewPhotoSampleBuffer:` | nil | AVFCapture IMP |
| 71-73 | `AVCapturePhotoOutput -captureOutput:didFinishProcessing...` (3 delegate-protocol selectors) | fake IMP | nil |
| 80 | `AVCaptureVideoDataOutput -setSampleBufferDelegate:queue:` | fake IMP | AVFCapture IMP |
| 81 | `AVCaptureVideoDataOutput -captureOutput:didOutputSampleBuffer:fromConnection:` | fake IMP | nil |
| 82 | `AVCaptureMetadataOutput -setMetadataObjectsDelegate:queue:` | fake IMP | AVFCapture IMP |
| 83 | `AVCaptureMetadataOutput -captureOutput:didOutputMetadataObjects:fromConnection:` | fake IMP | nil |

On the real framework 9 entries hold AVFCapture IMPs, 1 holds a QuartzCore IMP,
1 is the protector's own IMP and 6 are nil. E10 skips nil entries, so those 6
selectors (the delegate-protocol methods and `-step:`) are never checked on a
device. The fake classes had populated them and had missed the two class methods.

Results, fake vs real (iOS 14.2.1 profile unless noted; full rows in
[`results_core.md`](../data/bench/results_core.md#camera-on-the-real-avfcapture-classes)):

| Check | fake classes | real AVFCapture |
|---|---|---|
| clean | no detection | no detection (real `PACIBSP` prologues do not match the E11 patterns) |
| E10 swizzle `-startRunning` | evt 54, 0x4000/4096 observe | same |
| E10 swizzle `+jpegStillImageNSDataRepresentation:` | not testable (slot nil) | evt 68, 0x4000/4096 |
| E10 swizzle `-[CALayer addSublayer:]` | not testable | evt 64, 0x4000/4096 |
| E10 swizzle outside the table | - | not detected |
| E10 re-swizzle of the protector's target | evt 69 | evt 69 |
| E11 `LDR X16,#8; BR X16` in `-setSampleBufferDelegate:queue:` | evt 80 | evt 80, raised from E11 over the real prologue |
| E11 `ADRP/ADD/BR X16` in `-startRunning` | - | evt 54, raised from E11 |
| E10 / E11 on a '20' build | 0x1000/798, 0x2000/799, seal + wipe | same |
| CAM-1 clean / no ICC / corrupt ICC / not JPEG | 0x1000 / 0x2000 / 0x1000 / 0x5001 | identical results through the real swizzled class |

## Findings the bench produced (vs. static reading)

```mermaid
flowchart LR
    S["static inventory"] --> B["bench"]
    B --> C1["JB-03 symlinks: dead code"]
    B --> C2["'iOS 14' = iOS 16 build prefix"]
    B --> C3["INT-02 watches exit() prologue,<br/>not the Mach-O header"]
    B --> C4["JB-01/02: observe-only 761,<br/>not the 797 block screen"]
    B --> C5["ENV-01 outlier needs > 7 per group"]
    B --> C6["photo: no ICC → 0x2000, not JPEG → 0x5001;<br/>corrupt ICC undetected"]
    B --> C7["INT-04 resources: evt 20, not 2"]
    B --> C8["BRK on dyld notifier at launch<br/>breaks the runtime → spurious 750"]
    B --> C9["URL hooks skip the check for any<br/>explicit port or non-https scheme"]
    B --> C10["tag 0x29 = probe cipher list,<br/>not proxy handling"]
    B --> C11["sendSynchronousRequest deny<br/>with error:NULL crashes"]
    B --> C12["real AVFCapture: 6 of 17 E10 slots nil,<br/>CALayer swizzle trips slot 64"]
```

Full matrices: [`data/bench/results_core.md`](../data/bench/results_core.md) ·
[`data/bench/results_network.md`](../data/bench/results_network.md) ·
[`data/bench/results_env_outlier.md`](../data/bench/results_env_outlier.md).
