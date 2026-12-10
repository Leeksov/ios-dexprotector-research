# Chomper test bench

A [Chomper](https://github.com/sledgeh4w/chomper)-based harness that runs the
real `ios_runtime` end to end (bootstrap, all 10 constructors, fast and slow
monitor ticks) and lets each detector be triggered individually by injecting
one artifact. 94 scenarios; the clean controls produce no detections on
iOS 14.2.1, 16.4 and 17.4.

```mermaid
flowchart LR
    subgraph BENCH["tools/bench"]
        SC["scenarios.py<br/>94 scenarios"] --> EN["Env<br/>(files, sysctl, mounts, threads,<br/>IORegistry, ObjC classes, network)"]
        EN --> FK["fakes.py · netfakes.py · ctfake.py"]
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
```

## What the bench has to fake

| Need | How |
|---|---|
| bootstrap anti-emulation | `X10 = 1` after the exclusive-monitor probe; raw SVCs succeed; `csops` → `0x3301` |
| `task_info(TASK_DYLD_INFO)` | fake `dyld_all_image_infos`, own image within the first 64 entries (else the per-image decrypt is skipped) |
| imports | own `dlopen`/`dlsym` written into the module's GOT slots |
| main executable | fake Mach-O carrying `cryptid` and entitlements (`get-task-allow`) |
| OS version | rootfs is iOS 14.2.1; iOS 16/17 faked after the bootstrap |
| AVFoundation | six AVCapture classes registered with realistic methods |
| IOKit | fake IORegistry (entry IDs, classes, `IODeviceTree` properties) |
| network | in-process Python TLS server, fake CT logs/SCTs, SecTrust, proxy dicts, ifaddrs |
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
| camera | `av_swizzle*`, `av_inline*`, `av_swizzle_photo`, `photo_clean`, `photo_noicc`, `photo_badicc`, `photo_notjpeg` |
| environment | `env_userspace_reboot`, `env_uc_reorder`, `env_wlan_respawn`, `env_uc_outlier_hit`, `env_uc_outlier_ctl` |
| network | `net_*` (26) |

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
```

Full matrices: [`data/bench/results_core.md`](../data/bench/results_core.md) ·
[`data/bench/results_network.md`](../data/bench/results_network.md) ·
[`data/bench/results_env_outlier.md`](../data/bench/results_env_outlier.md).
