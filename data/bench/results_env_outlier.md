# ENV-01 outlier sub-check and syscall sweep

## ENV-01 `+0x94` outlier (`rasp_check_env_metrics`, `0x1A094`)

`rasp_env_classify_entry` splits IOService entries with ID >= 2^32 into:

* A: class ends in `UserClient`, starts with `IOUserServer` / `IOUserService` / `IOUserNetwork`, or is `IO80211Controller`, `IOSkywalkLegacyEthernetInterface`, `AppleUserHIDEvent`, `CCIOService`
* B: every other entry (plain kernel services)

Runs only when both groups have more than 7 entries. Cutoff = p95 of sorted B
(if B has >= 10 entries, a step >= 16x the mean step from index 8 on can lower
it to the preceding value when that value is >= the median). Hit when no A entry
is <= cutoff and `min(A) > (cutoff + p95) / 2`, i.e. every user client and
DriverKit service was created after the kernel finished enumerating (userspace
reboot). Reaction: flag `0x4000`, event 128, code 4096, API bit `0x100`, report only.

| Scenario | Registry | `+0x94` | Result |
|---|---|---|---|
| `env_uc_outlier_hit` | 13 kernel services, all registered before any user client | 1 | flag 0x4000, evt 128, code 4096, observe |
| `env_uc_outlier_ctl` | same 13, 3 registered late, interleaved with user clients | 0 | clean |

## Syscall sweep

All 12 SVC-containing functions were emulated from their entry points (original
bytes and deobfuscated bytes), reaching all 40 `SVC` sites. Every syscall number
matches the IDB comments. Table: [`data/maps/svc_sweep_table.json`](../maps/svc_sweep_table.json),
arguments: [`data/maps/svc_args_orig.txt`](../maps/svc_args_orig.txt).
`0x1087E0` = `getfsstat64(buf, 3*2168, MNT_NOWAIT)`; the apticket probe uses `access(path, R_OK)`.
