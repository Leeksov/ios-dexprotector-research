#!/usr/bin/env python3
"""Build results.md from runs/<scenario>.json (written by bench.py --all)."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from scenarios import SCENARIOS

# static inventory expectation: (detector ids, flag bits, code, evt ids, reaction)
EXPECT = {
    "clean": ("-", "0", "-", "-", "none"),
    "jb_files": ("JB-01", "0x4 (+0x800 agg.)", "761", "49", "block screen (tag 0x0A) 797/761"),
    "jb_dirs": ("JB-02", "0x4 (+0x800 agg.)", "761", "50", "block screen"),
    "jb_symlink": ("JB-03", "0x8 (+0x800 agg.)", "761", "52", "block screen"),
    "jb_var_jb": ("JB-08", "0x800", "797", "38", "block screen 797"),
    "jb_mount_md0": ("JB-04 (+JB-06)", "0x800", "797", "34 (+36)", "block screen 797"),
    "jb_rootfs_hfs": ("JB-05", "0x800", "797", "35", "block screen 797"),
    "jb_rootfs_nosnap": ("JB-06", "0x800", "797", "36", "block screen 797"),
    "jb_multi_root": ("JB-07", "0x800", "797", "37", "block screen 797"),
    "jb_bundle_root": ("JB-13", "0x800", "797", "113", "block screen 797"),
    "jb_amfi_oid": ("JB-12", "0x800", "797", "53", "block screen 797"),
    "jb_tweak_timing": ("JB-15", "-", "797 (0x31D)", "114", "report-only (non-'20' build)"),
    "jb_jbserver": ("JB-10", "0x800", "797", "40", "block screen 797"),
    "jb_preboot": ("JB-11", "0x800", "797", "41", "block screen 797"),
    "jb_port_bind": ("JB-14", "0x4000", "4096", "-", "report (observe)"),
    "debugger_ptraced": ("E1", "0x40", "752", "21", "seal + wipe"),
    "debugger_hwbp": ("E2", "0x40", "752", "131", "seal + wipe"),
    "debugger_hwwp": ("E2", "0x40", "752", "132", "seal + wipe"),
    "debugger_brk_notifier": ("E3 (+E3b bootstrap)", "0x40", "752", "17 / 33", "seal + wipe"),
    "debugger_get_task_allow": ("E5", "0x40", "752", "2", "seal + wipe"),
    "debugger_cs_debugged": ("E4", "API 0x1 only", "-", "-", "bootstrap aborts"),
    "devmode": ("DEV-01/02", "0x400 (+0x4000)", "796", "25", "'20' build & tag9 -> block 796"),
    "devmode_ios17": ("DEV-01/02", "0x400 (+0x4000)", "796", "25", "report (observe), tag 0x21=0"),
    "clean_ios16": ("-", "0", "-", "-", "none"),
    "emulator_vphone": ("EMU-06", "0x2", "754", "120", "block screen 754"),
    "emulator_cache": ("EMU-02", "0x2", "754", "4", "seal + wipe"),
    "emulator_nometal": ("EMU-05", "0x2", "754", "8", "seal + wipe"),
    "emulator_mac_home": ("EMU-04", "0x2", "754", "7", "seal + wipe"),
    "emulator_apticket": ("EMU-07", "0x2", "754", "121", "block screen 754"),
    "emulator_preboot": ("EMU-01", "0x2", "754", "3", "seal + wipe"),
    "cryptid0": ("INT-03", "0x10", "773", "22", "seal + wipe"),
    "int_header": ("INT-02", "0x100", "751", "24 / 16", "seal + wipe"),
    "int_text": ("INT-05", "0x80", "750", "1", "seal + wipe"),
    "hook_dobby": ("E8", "-", "798 (0x31E)", "117", "seal + wipe"),
    "frida_thread": ("E6", "0x2000", "799", "118", "seal + wipe"),
    "frida_memsig": ("E7 sig A", "-", "799 (0x31F)", "115", "seal + wipe"),
    "hook_trampoline": ("E7 sig B", "-", "799 (0x31F)", "115", "seal + wipe"),
    "hook_exit_patch": ("INT-02 (not in inventory as exit check)", "0x100", "751", "24 / 16", "seal + wipe"),
    "debugger_brk_late": ("E3", "0x40", "752", "17 / 33", "seal + wipe"),
    "emulator_iokit": ("EMU-08", "0x2", "754", "130", "block screen 754"),
    "jb_tweak_timing_ios16": ("JB-15", "-", "797 (0x31D)", "114", "enforce on '20' build: seal + wipe"),
    "devmode_enoent_ios16": ("DEV-01/02", "0x400?", "796?", "25", "inventory: ENOENT handled separately"),
    "jb_symlink_inverted": ("JB-03", "0x8", "761", "52", "observe report"),
    "jb_symlink_ios16": ("JB-03", "0x8", "761", "52", "observe report"),
    "env_userspace_reboot": ("ENV-01 (+0x8C)", "0x800 agg. (+0x4000?)", "797", "116 sub 2", "block screen 797"),
    "env_uc_reorder": ("ENV-01 (+0x88)", "0x800 agg.", "797", "116 sub 1", "block screen 797"),
    "env_uc_outlier": ("ENV-01 (+0x94)", "0x4000", "4096", "128", "observe"),
    "clean_ios17": ("-", "0", "-", "-", "none"),
    "env_wlan_respawn": ("ENV-01 (+0x98)", "0x4000", "4096", "129", "observe"),
    "av_swizzle": ("E10", "0x1000", "798", "54 (sub 0)", "seal + wipe"),
    "av_inline": ("E11", "0x2000", "799", "80 (sub 1)", "seal + wipe"),
    "av_swizzle_photo": ("E10 (own IMP whitelisted?)", "0x1000", "798", "69", "seal + wipe"),
    "photo_clean": ("F1", "0", "-", "-", "none (ICC result 0x10xx)"),
    "photo_noicc": ("F1", "0x4000", "4096", "66 + 0x4000/0x4005/0x5000/0x5001", "report"),
    "photo_badicc": ("F1", "0x4000", "4096", "66 + code", "report"),
    "photo_notjpeg": ("F1", "0x4000", "4096", "66 + code", "report"),
    "int_resource": ("INT-04", "0x200", "750", "2", "seal + wipe"),
    "int_resource_skipped": ("INT-04 (skip list)", "0", "-", "-", "none"),
    "hook_dladdr_inline": ("E12 / INT-01", "0x100", "751", "23 / 9", "seal + wipe"),
}


VERDICT = {
    "clean": "yes: no flags, no reports, no reactions (iOS 14.2.1 profile)",
    "clean_ios16": "yes: no detections on the iOS 16.4 profile (dev-mode 0, consistent AMFI OIDs, stock preboot layout)",
    "jb_files": "partly: flag 0x4/761, evt 49, API 0x10 as listed, but JB-01 reports itself with observe and does NOT feed the aggregated 0x800/797 block-screen reaction (inventory 2.14 wrong for JB-01/02)",
    "jb_dirs": "partly: same as jb_files (evt 50, observe-only, no aggregated reaction)",
    "jb_symlink": "NO: lstat() of all 7 paths returning S_IFLNK (or plain existence) never set flag 0x8; JB-03 does not read st_mode in emulation (see report)",
    "jb_var_jb": "yes",
    "jb_mount_md0": "yes (JB-04 and JB-06 both fire, as expected for /dev/md0)",
    "jb_rootfs_hfs": "yes", "jb_rootfs_nosnap": "yes", "jb_multi_root": "yes", "jb_bundle_root": "yes",
    "jb_amfi_oid": "yes, but only on a '2x' (iOS 16+) build: on 18B121 (iOS 14) JB-12 is skipped (inventory says iOS >= 14). Consistent OIDs = constraints < env_logging < status < resolved",
    "jb_tweak_timing": "yes: explicit code 0x31D, evt 114, observe (enforce=0), no reaction",
    "jb_tweak_timing_ios16": "yes: on a '20' build the same probe reports with enforce=1 and wipes (last_error not set: explicit-code path)",
    "jb_jbserver": "yes (XPC jbserver root-path -> evt 40)",
    "jb_preboot": "yes (nlink 8 vs 7 expected)",
    "jb_port_bind": "yes, plus: the event carries id 48 (inventory: none); runs only when kern.osversion starts with '20'",
    "debugger_ptraced": "yes (startup + every 2 s)",
    "debugger_hwbp": "yes (evt 131)", "debugger_hwwp": "yes (evt 132)",
    "debugger_brk_notifier": "yes for E3b: BRK at start makes the bootstrap abort (API 0x1, per-image decrypt skipped); downstream InitFunc_2 crashes and the 2 s INT-05 text-hash then fires 0x80/750 because the bench pool/name fixups differ from a completed bootstrap",
    "debugger_brk_late": "yes (fast tick evt 17, dispatcher evt 33)",
    "debugger_get_task_allow": "yes (evt 2)",
    "debugger_cs_debugged": "yes: bootstrap aborts, only API bit 0x1; nothing else initialises",
    "devmode": "yes, enforcing: on a '20' build tag 9 makes it block (796); flag 0x4000 not set here (raw result path only on iOS > 16)",
    "devmode_ios17": "yes: 0x400 + 0x4000, observe only (tag 0x21 = 0)",
    "devmode_enoent_ios16": "new: a missing developer_mode_status sysctl (ENOENT) on iOS 16 is itself a hit -> block 796",
    "emulator_vphone": "yes", "emulator_cache": "yes", "emulator_nometal": "yes", "emulator_mac_home": "yes",
    "emulator_apticket": "yes (accessible = anomaly)", "emulator_preboot": "yes", "emulator_iokit": "yes (evt 130)",
    "cryptid0": "yes (API 0x4 = 'manualInstall' getter)",
    "int_header": "NO, inventory wrong: INT-02 does not look at the own mach_header (patching it is not detected)",
    "hook_exit_patch": "new semantics: INT-02 actually snapshots the first bytes of libsystem_c exit() (GOT 0x1B43E8) at bootstrap and fires 751 (evt 24/16) when they change",
    "int_text": "yes: patched __text -> 0x80/750 evt 1 on the 2 s tick; unmodified text passes, so the tag 0x23 blob does validate the loaded text",
    "hook_dobby": "yes (explicit 0x31E, evt 117)",
    "frida_thread": "yes (evt 118 via the add-image callback)",
    "frida_memsig": "yes (explicit 0x31F, evt 115, sig byte A=1)",
    "hook_trampoline": "yes (explicit 0x31F, evt 115)",
    "jb_symlink_inverted": ("JB-03", "0x8", "761", "52", "observe report"),
    "jb_symlink_ios16": ("JB-03", "0x8", "761", "52", "observe report"),
    "env_userspace_reboot": ("ENV-01 (+0x8C)", "0x800 agg. (+0x4000?)", "797", "116 sub 2", "block screen 797"),
    "env_uc_reorder": ("ENV-01 (+0x88)", "0x800 agg.", "797", "116 sub 1", "block screen 797"),
    "env_uc_outlier": ("ENV-01 (+0x94)", "0x4000", "4096", "128", "observe"),
    "clean_ios17": ("-", "0", "-", "-", "none"),
    "env_wlan_respawn": ("ENV-01 (+0x98)", "0x4000", "4096", "129", "observe"),
    "av_swizzle": ("E10", "0x1000", "798", "54 (sub 0)", "seal + wipe"),
    "av_inline": ("E11", "0x2000", "799", "80 (sub 1)", "seal + wipe"),
    "av_swizzle_photo": ("E10 (own IMP whitelisted?)", "0x1000", "798", "69", "seal + wipe"),
    "photo_clean": ("F1", "0", "-", "-", "none (ICC result 0x10xx)"),
    "photo_noicc": ("F1", "0x4000", "4096", "66 + 0x4000/0x4005/0x5000/0x5001", "report"),
    "photo_badicc": ("F1", "0x4000", "4096", "66 + code", "report"),
    "photo_notjpeg": ("F1", "0x4000", "4096", "66 + code", "report"),
    "int_resource": ("INT-04", "0x200", "750", "2", "seal + wipe"),
    "int_resource_skipped": ("INT-04 (skip list)", "0", "-", "-", "none"),
    "jb_symlink_inverted": "explains JB-03: flag 0x8/761, evt 52 (observe) appear only when lstat() FAILS while the stat buffer holds S_IFLNK. The st_mode test sits on the error branch, so on a real kernel (which leaves the memset buffer untouched on error) JB-03 can never fire",
    "jb_symlink_ios16": "NO (as on iOS 14): JB-03 is dead on every OS version tried",
    "env_userspace_reboot": "yes: +0x8C metric (RootDomainUserClient vs boot services >= 10000) -> evt 116 v2, aggregated 0x800/797 block screen",
    "env_uc_reorder": "yes: +0x88 metric (IOSurfaceRootUserClient opened before IOHIDEventServiceUserClient; checked only when iOS major < 17) -> evt 116 v1, 0x800/797 block screen",
    "env_uc_outlier": "NOT triggered: the +0x94 percentile metric needs > 7 entries in a second population that the fake registry does not provide (count stayed 7)",
    "clean_ios17": "yes: clean on iOS 17.4 with a normal registry",
    "env_wlan_respawn": "yes, with corrected semantics: metric = ID(IOPCIDevice named 'wlan') - ID(IOUserServer whose name contains 'bcmwlan') > 199 -> flag 0x4000/4096, evt 129, observe (inventory has the names and the direction swapped)",
    "av_swizzle": "partly: detected (evt 54) but on the '18' build it takes the report-only branch: flag 0x4000/4096, observe, no wipe (the inventory caveat is confirmed)",
    "av_inline": "partly: detected (evt 80) but report-only 0x4000/4096 on the '18' build",
    "av_swizzle_ios16": "yes: on a '20' build E10 takes the enforcing branch exactly as inventoried: 0x1000/798, evt 54, seal + wipe",
    "av_inline_ios16": "yes: on a '20' build E11 enforces: 0x2000/799, evt 80, seal + wipe",
    "av_swizzle_photo": "yes: re-swizzling the protector's own capturePhotoWithSettings:delegate: target is detected (evt 69); only the protector's own IMP is whitelisted",
    "photo_clean": "yes: the call goes through secure_capturePhotoWithSettings:delegate: -> ForwardingProxy_C -> ICC check result 0x1000 (good); the original delegate is called; no report",
    "photo_noicc": "yes, with a different code: ICC check result 0x2000 (inventory lists 0x4000/0x4005/0x5000/0x5001) -> flag 0x4000/4096, evt 66 (+v8192), observe, API 0x80; delegate still called",
    "photo_badicc": "NOT detected: 16 corrupted bytes inside the ICC tag data still give result 0x1000, so the check validates structure/header fields rather than a checksum over the whole profile",
    "photo_notjpeg": "yes: result 0x5001 (one of the inventoried codes) -> 0x4000/4096, evt 66, observe",
    "int_resource": "yes, but the event id is 20 (inventory: 2): 0x200/750, seal + wipe on the 2 s tick",
    "int_resource_skipped": "yes: changes under _CodeSignature/ and *.lproj/ are ignored",
    "net_policy": "partial smoke test: with policy A forced into the cfg struct before +load, the three network +load methods and rasp_telemetry_init run without crashing and policy check sub_53B98 is callable, but no fishhook rebinding / swizzle was observed (the +load gate is probably not BBF978 alone)",
    "net_policy_enforce": "partial: same as net_policy; sub_53B98 returns without starting the TLS probe for the forced entry (entry layout or a further gate not reproduced)",
    "hook_dladdr_inline": "yes (INT-01: 0x100/751, evt 23 dispatcher / 9 fast tick)",
}


for _k, _v in list(VERDICT.items()):      # expectation tuples that landed in VERDICT
    if isinstance(_v, tuple): EXPECT[_k] = _v; del VERDICT[_k]
EXPECT.update({
    "av_swizzle_ios16": ("E10", "0x1000", "798", "54", "seal + wipe"),
    "av_inline_ios16": ("E11", "0x2000", "799", "80", "seal + wipe"),
    "net_policy": ("F8/F9 module init", "-", "-", "-", "hooks installed"),
    "net_policy_enforce": ("F8/F9 TLS probe", "-", "-", "-", "probe + report"),
})


# camera scenarios on the real AVFCapture classes (realav.py, iOS 17.2.1 device build)
EXPECT.update({
    "rav_clean": ("-", "0", "-", "-", "none"),
    "rav_swizzle": ("E10", "0x1000", "798", "54 (sub 0)", "seal + wipe"),
    "rav_swizzle_cls": ("E10", "0x1000", "798", "68", "seal + wipe"),
    "rav_swizzle_unmonitored": ("-", "0", "-", "-", "none"),
    "rav_swizzle_calayer": ("E10", "0x1000", "798", "64", "seal + wipe"),
    "rav_inline": ("E11", "0x2000", "799", "80 (sub 1)", "seal + wipe"),
    "rav_inline_adrp": ("E11", "0x2000", "799", "54 (sub 1)", "seal + wipe"),
    "rav_swizzle_photo": ("E10", "0x1000", "798", "69", "seal + wipe"),
    "rav_photo_clean": ("F1", "0", "-", "-", "none (ICC result 0x10xx)"),
    "rav_photo_noicc": ("F1", "0x4000", "4096", "66 + code", "report"),
    "rav_photo_badicc": ("F1", "0x4000", "4096", "66 + code", "report"),
    "rav_photo_notjpeg": ("F1", "0x4000", "4096", "66 + code", "report"),
    "rav_swizzle_ios16": ("E10", "0x1000", "798", "54", "seal + wipe"),
    "rav_inline_ios16": ("E11", "0x2000", "799", "80", "seal + wipe"),
})
VERDICT.update({
    "rav_clean": "yes: real classes, real IMPs, snapshot taken by InitFunc_1, no flags or reports; the real arm64e prologues (PACIBSP) do not match the E11 trampoline patterns",
    "rav_swizzle": "same as av_swizzle: evt 54, report-only 0x4000/4096 on the '18' build",
    "rav_swizzle_cls": "new (not reachable with the fake classes): a monitored class method (+jpegStillImageNSDataRepresentation:, id 68) is snapshotted only on the real class; swizzling it gives evt 68, 0x4000/4096",
    "rav_swizzle_unmonitored": "yes: a method outside the 17-entry table (+[AVCaptureVideoPreviewLayer layerWithSession:]) is not checked",
    "rav_swizzle_calayer": "new: entry 64 (-addSublayer:) resolves to the inherited -[CALayer addSublayer:], so swizzling CALayer itself raises the AVCapture event 64",
    "rav_inline": "same as av_inline: LDR X16,#8 / BR X16 over the real prologue of -[AVCaptureVideoDataOutput setSampleBufferDelegate:queue:] -> evt 80, raised from E11",
    "rav_inline_adrp": "yes: ADRP X16 / ADD X16 / BR X16 over -[AVCaptureSession startRunning] -> evt 54 raised from E11 (the event id is the method slot, not the detector)",
    "rav_swizzle_photo": "same as av_swizzle_photo: only the protector's own IMP is whitelisted (evt 69)",
    "rav_photo_clean": "same as photo_clean: real AVCapturePhotoOutput swizzled at init; the call reaches the original IMP with the ForwardingProxy_C delegate; ICC result 0x1000, no report",
    "rav_photo_noicc": "same as photo_noicc: ICC result 0x2000 -> 0x4000/4096, evt 66 (+v8192), observe; delegate still called",
    "rav_photo_badicc": "same as photo_badicc: NOT detected (ICC result 0x1000)",
    "rav_photo_notjpeg": "same as photo_notjpeg: result 0x5001 -> 0x4000/4096, evt 66 (+v20481)",
    "rav_swizzle_ios16": "same as av_swizzle_ios16: 0x1000/798, evt 54, seal + wipe",
    "rav_inline_ios16": "same as av_inline_ios16: 0x2000/799, evt 80, seal + wipe",
})


def fmt_s(s):
    flags = set(); codes = []; evts = []
    for r in s["reports"]:
        flags.add(r["flags_in"])
        if r["code"] and r["code"] not in codes: codes.append(r["code"])
    for c in s["report_codes"]:
        try:
            v = int(c["args"][1], 16) if len(c["args"]) > 1 else None
        except Exception:
            v = None
    rc = ["%s" % (c["args"]) for c in s["report_codes"]]
    reacts = []
    for r in s["reactions"]:
        k = r["kind"].replace("REACT_", "")
        t = "%s(%s)@%s" % (k, r["last_error"], r["phase"])
        if t not in reacts: reacts.append(t)
    enf = sorted(set("%s:%s" % (r["phase"], "enforce" if r["enforce"] else "observe") for r in s["reports"]))
    return flags, codes, rc, reacts, enf


def main():
    rows = []
    for name in SCENARIOS:
        f = os.path.join(HERE, "runs", name + ".json")
        if not os.path.exists(f):
            rows.append((name, None)); continue
        rows.append((name, json.load(open(f))["summary"]))
    out = ["# ios_runtime Chomper bench: results matrix", "",
           "Generated by `report.py` from `runs/*.json` (`bench.py --all`, 3 fast + 2 slow monitor ticks after the InitFuncs).",
           "Columns: detectors whose (normalised) result was a hit; every `g_rasp_threat_flags` bit seen; codes derived from the flags at",
           "`rasp_report_threat` (explicit `rasp_report_threat_code` args listed separately); event tags in the serialized report(s);",
           "reactions seen at the stubbed reaction functions (`last_error` in parentheses); expected values are the static inventory.", "",
           "| scenario | detector hits | flag bits | API bits | codes | explicit-code reports | event ids | reports (phase:mode) | reaction | expected (det / flag / code / evt / reaction) | match? |",
           "|---|---|---|---|---|---|---|---|---|---|---|"]
    for name, s in rows:
        exp = EXPECT.get(name, ("?",) * 5)
        if s is None:
            out.append("| %s | (not run) |||||||| %s | |" % (name, " / ".join(exp))); continue
        flags, codes, rc, reacts, enf = fmt_s(s)
        crash = "; CRASH " + ", ".join(c["fn"] for c in s["crashes"]) if s["crashes"] else ""
        out.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
            name, ", ".join(s["detector_hits"]) or "-", s["threat_flag_bits_ever"], s["api_bits_ever"],
            ", ".join(map(str, codes)) or "-", "<br>".join(rc) or "-", ", ".join(map(str, s["evt_ids"])) or "-",
            ", ".join(enf) or "-", ", ".join(reacts) or "-", " / ".join(exp), VERDICT.get(name, "") + (" (process stops after the reaction: emulation ends with a crash in the stubbed UI/exit path)" if crash and s["reactions"] else crash)))
    open(os.path.join(HERE, "results_table.md"), "w").write("\n".join(out) + "\n")
    print("\n".join(out))


if __name__ == "__main__":
    main()
