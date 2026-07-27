# Revolut iOS — Host Binary Jailbreak / Anti‑Tamper / Anti‑Analysis Indicator Inventory

Static reverse‑engineering of the **host `Revolut` Mach‑O** (main executable of `Revolut.app`).

- **File:** `analysis/host/Revolut`
- **Type:** Mach‑O 64‑bit executable, thin **arm64** (`MH_MAGIC_64`, `EXECUTE`, PIE, `DYLDLINK`), 252 MB
- **Extraction:** `strings -a -n 5` → 518,266 strings. Binary is DexProtector‑obfuscated, so only *plaintext* RASP indicators surface; the encrypted material stays opaque.
- **Date:** 2026‑07‑27

## TL;DR

The **companion RASP library `ios_runtime.framework` contributes ZERO plaintext security strings** (jb=0, dbg=0, integ=0, hook=0, tls=0 in the triage) — it performs detection via direct syscalls with all indicator strings encrypted. **The plaintext jailbreak / anti‑tamper indicators live in the host `Revolut` binary**, contributed by several *statically‑linked* third‑party SDKs (Incode, Credolab, Incognia, Fourthline, NFCPassportReader, Firebase App Check) plus two additional obfuscated denylist modules. Each of these SDKs ships its **own independent** jailbreak path/dylib denylist, which is why the host binary contains multiple overlapping copies.

Notably **absent** from the host as plaintext (⇒ handled only by `ios_runtime` via encrypted syscalls): `PT_DENY_ATTACH`, `csops`, `P_TRACED`, `task_for_pid`, `DYLD_INSERT_LIBRARIES`, and the Frida runtime thread‑names `gum-js-loop` / `gmain` / `re.frida.server`.

## Category counts (host `Revolut` binary)

| Category | Count (triage) | Notes |
|---|---|---|
| Jailbreak app/file paths + tokens | **114** | ~101 unique filesystem paths + app bundles + markers |
| Debugger / anti‑debug | **24** | mostly log strings + `sysctl.proc_translated` (Rosetta), `hw.*` cpu |
| Integrity / attestation / anti‑tamper | **82** | App Attest, DeviceCheck, Firebase App Check, tamper checks |
| Loader / hooking (swizzle/dlopen) | **18** | mostly Firebase/GoogleUtilities swizzlers + `dlopen` |
| Transport security (TLS pinning) | **45** | TrustKit (bulk lives in `ExtensionsWrapper.framework`) |
| `filesystem_probe` (triage) | 369 | **mostly false positives** — substring hits on `Statement`/`Status`/`State` |

> The triage’s `filesystem_probe=369` is noise (matches “stat” inside `FinancialStatement`, `TravelStatus`, `CallState`, …). Discount it.

---

## 1. Jailbreak app / file paths (~101 unique)

The host contains **at least three distinct, complete path denylists** (see SDK attribution §7). Deduplicated highlights:

**Classic app bundles**
```
/Applications/Cydia.app        /Applications/Sileo.app        /Applications/Zebra.app
/Applications/blackra1n.app     /Applications/FakeCarrier.app  /Applications/Icy.app
/Applications/IntelliScreen.app /Applications/MxTube.app       /Applications/RockApp.app
/Applications/SBSettings.app    /Applications/WinterBoard.app  /Applications/FlyJB.app
```

**MobileSubstrate / tweak infrastructure**
```
/Library/MobileSubstrate/MobileSubstrate.dylib
/Library/MobileSubstrate/CydiaSubstrate.dylib
/Library/MobileSubstrate/DynamicLibraries            (+ .../Veency.plist, LiveClock.plist,
/Library/Frameworks/CydiaSubstrate.framework          PreferenceLoader.{dylib,plist},
/usr/lib/substrate  /usr/lib/libhooker.dylib          SSLKillSwitch2.plist)
/usr/lib/libsubstitute.dylib  /usr/lib/TweakInject   /usr/lib/libjailbreak.dylib
/Library/dpkg/info/com.ex.substitute.list            /usr/lib/ABSubLoader.dylib  /usr/lib/ABDYLD.dylib
/Library/PreferenceBundles/{Cephei,FlyJBPrefs,ABypassPrefs,ShadowPreferences,LibertyPref,libhbangprefs}.bundle
```

**Rootless (`/var/jb`) — modern jailbreaks (Dopamine/palera1n/XinaA15/Fugu15/Taurine)**
```
/var/jb/usr/lib/{ellekit.dylib,libhooker.dylib,libsubstitute.dylib,substrate,pspawn_payload.dylib,TweakInject}
/var/jb/usr/bin/jailbreakd  /var/jb/usr/libexec/substrated  /var/jb/usr/lib/libjailbreak.dylib
/var/jb/Applications/{Cydia,Sileo}.app  /var/jb/Library/dpkg  /var/jb/var/lib/dpkg  /var/jb/etc/apt
/var/jb/.procursus_strapped  /var/jb/.installed_dopamine  /var/jb/.installed_taurine
/var/jb/.installed_fugu15    /var/jb/.installed_xina       /var/jb/prep_bootstrap.sh
/basebin/jbinit  /basebin/jbrand      (roothide Dopamine)
systemhook.dylib  roothideinit.dylib  (roothide artifacts)
```

**TrollStore**
```
/var/containers/Bundle/Application/trollstore   /var/containers/Bundle/trollstore
/var/mobile/Containers/Data/Application/trollstore
/var/mobile/Library/{Application Support,Caches}/trollstore
```

**Package managers / apt / dpkg / ssh / shells**
```
/etc/apt  /private/var/lib/apt  /private/var/cache/apt/  /var/log/apt  /var/lib/cydia  /private/var/lib/cydia
/etc/apt/sources.list.d/{sileo.sources,electra.list}   /etc/apt/undecimus/undecimus.list
/var/lib/dpkg/info/mobilesubstrate.md5sums   /usr/share/jailbreak/injectme.plist
/bin/bash  /bin/sh  /bin.sh  /usr/sbin/sshd  /usr/bin/ssh  /usr/bin/sshd  /etc/ssh/sshd_config
/usr/libexec/{ssh-keysign,sftp-server}  /usr/sbin/frida-server
```

**Jailbreak install markers / misc**
```
/var/checkra1n.dmg  /var/tmp/jailbreak.txt  /private/var/tmp/cydia.log  /usr/libexec/cydia/firmware.sh
/jb/amfid_payload.dylib  /jb/jailbreakd.plist  /jb/libjailbreak.dylib  /jb/offsets.plist
/.cydia_no_stash  /.installed_unc0ver  /.bootstrapped  /.bootstrapped_electra  /.procursus_strapped  /.fseventsd
/private/var/stash  /private/var/log/syslog  /var/binpack/Applications/loader.app  /var/lib/alternatives
/Library/Frameworks/AltList.framework  /Library/BawAppie/ABypass  /usr/lib/pspawn_payload.dylib
/System/Library/LaunchDaemons/{com.saurik.Cydia.Startup.plist,com.ikey.bbot.plist}
/var/mobile/Library/Preferences/{jp.akusio.kernbypass.plist,me.jjolano.shadow.plist,ABPattern}
```

## 2. Dylib / tweak / injection names (bare tokens)

```
CydiaSubstrate   MobileSubstrate(.dylib)   SubstrateLoader(.dylib)   SubstrateInserter   SubstrateBootstrap
libsubstrate     substitute / libsubstitute.dylib / substitute_hook_function / LinkSubstitute
libhooker        ElleKit / libellekit      TweakInject(.dylib)
FridaGadget      frida    frida-gadget      libfrida    libfrida-gadget    frida_agent_main    frida-server
cynject          libcycript                RocketBootstrap / rocketbootstrap   WeeLoader
ABypass          FlyJB    Cephei            Shadow      AppSyncUnified-FrontBoard.dylib
SSLKillSwitch(.dylib) / SSLKillSwitch2.dylib
MSHookFunction   MSHookMessageEx           systemhook.dylib   roothideinit.dylib   pspawn_payload.dylib
```
> False positives (business logic) to ignore: `SubStrategy*`, `substituteCars/Vehicles`, `isSubstituteCarAvailable` (car insurance), `FRIDAY`/`goodFriday`/`blackfriday` (calendar).

## 3. URL schemes

```
cydia://package/com.example.package     sileo://     zbra://
```
Bare scheme tokens used in `canOpenURL` / `LSApplicationQueriesSchemes` probes:
```
cydia  sileo  zbra/zebra  filza  undecimus  activator  installer  saily  dopamine
```
Supporting strings: `com.incognia.can_open_cydia_url`, `com.incognia.jailbreak_suspect_urls`,
`Delete jailbreak can open cydia url from defaults`,
`Jailbreak detection is limited. Please add all URL Schemes to Info.plist file:` + `<key>LSApplicationQueriesSchemes</key>`.

## 4. sysctl / kernel names (plaintext)

```
hw.machine   hw.model   kern.osversion   sysctl.proc_translated (Rosetta 2 check)
hw.pagesize  hw.physicalcpu_max  hw.logicalcpu_max
```
Context strings (AppsFlyer / analytics, not core RASP): `sysctlbyname("hw.physicalcpu_max") failed`, `WARN … sysctlbyname failed while trying to get hw.pagesize`, `WARN … sysctl failed while trying to get kinfo_proc`. `sysctl` appears in ~8 plaintext strings; the **anti‑debug `KERN_PROC`/`P_TRACED` usage is NOT plaintext here — it is inside `ios_runtime`** (encrypted).

## 5. Frida / debug tokens — and notable ABSENCES

**Present (static file/dylib/env names only):**
```
FridaGadget  frida  frida-gadget  libfrida-gadget  libfrida  frida_agent_main  frida-server
FRIDA_VERSION  LIBFRIDA_GADGET   [JAILBREAK] Suspicious library loaded: %@
```
Debug‑related log strings: `WARN [%s:%d] Debugger present - not installing handlers`, `FIRCLSProcessDebuggerAttached`, `App is attached to a debugger` (Crashlytics), `[AppsFlyer RemoteDebugger]`, `INVOKE_DEBUGGER_WAIT_FOR_ATTACH=0`, `Trace already started. Use stopTrace…`.

**ABSENT as plaintext in host (count = 0) ⇒ done by `ios_runtime` via encrypted direct syscalls:**
```
gum-js-loop   gmain   re.frida.server        (Frida runtime thread names)
PT_DENY_ATTACH   csops   P_TRACED   task_for_pid   DYLD_INSERT_LIBRARIES
```

## 6. Integrity / attestation / anti‑tamper (82)

- **Apple App Attest / DeviceCheck:** `DeviceIntegrityCheck`, `DeviceIntegrityCheckHelper`, `DeviceAppCheckInteractor`, `AppCheckProvider(Factory)`, `_DCErrorDomain`, `DCAppAttestService`, `DCDevice`, `exchangeAppAttestAttestation`, `generateAppAttestChallenge`, `deviceIntegrityToken`.
- **Firebase App Check (Google):** `GACAppAttestProvider`, `GACDeviceCheckProvider`, `com.firebase.app_check.app_attest_artifact_storage`, `com.google.GACAppAttestProvider`, `App Attest attestation was rejected by backend…`.
- **App/data tamper checks:** `KaTampered`/`kaTampered`, `tamperCheckEnabled`, `tamperSeverityLevel`, `DBTransformableIntegrityChecker`, `transformableIntegrityChecker`, `integrityHash`, `X-Integrity-Check`, `PRAGMA integrity_check`, `Code Signing`/`codeSigning`/`debugCodeSignal`.
- **NFC passport tamper:** `passportDataNotTampered`, `Passport passed Datagroup Tampering check`.
- **Fourthline OS‑compromise flags:** `isOsCompromised`, `osCompromised`, `FourthlineSDK…CollectedData.isOsCompromised`, `FourthlineCore…DeviceMetadata.osCompromised`.
- **Toggle/telemetry strings:** `jailbreakDetected`, `jailbreakDetectionDisabled`, `disableJailbreakDetection:`, `key_disableJailbreakDetection`, `skipAdvancedJailbreakValidation`, `The device's jailbreak was detected`.

---

## 7. SDK inventory & cluster attribution

Jailbreak/tamper indicators in the host binary are contributed by **statically‑linked** SDKs (they are NOT in the dynamic `LC_LOAD_DYLIB` list, so their code + plaintext strings were compiled into `Revolut`). Attribution was done by inspecting the Swift class names / log strings bracketing each string cluster in file‑offset order:

| Cluster (byte offset) | Owning SDK | Signature evidence | Character of its denylist |
|---|---|---|---|
| ~0x0BB6_8000 | **Incode** (`IncdOnboarding`, KYC/IDV) | `IncdOnboardingManager+JailbreakDetection.swift` (dev path `/Users/ivan/code/IncdOnboarding-revolut/…`), `The device's jailbreak was detected`, `Jailbreak detection is limited. Please add all URL Schemes…`, codenames `aristotle/buddha/confucius/diogenes`, `IncdOmniResources`, `curpValidation` | **Most modern & complete**: rootless `/var/jb`, TrollStore, XINA, kernbypass, fugu15, taurine, ellekit |
| ~0x0BB4_5000 | **Credolab** (`CredoAppCore`, `CredoAppContacts`; behavioral/credit scoring) | Cluster bracketed by `_TtC12CredoAppCore…`, `_TtC16CredoAppContacts…` | **Classic + roothide**: blackra1n, WinterBoard, SBSettings, IntelliScreen, Cephei, Shadow, `systemhook.dylib`, `roothideinit.dylib`, AppSyncUnified |
| ~0x0BB6_C000 | **Incognia** (`com.incognia.*`, `in.inlocomedia.*`; location/device fraud) | `com.incognia.jailbreak_suspect_urls`, `com.incognia.can_open_cydia_url`, `com.incognia.common.core.appattestation.*`, `com.incognia.common.core.executable.hash` | URL‑scheme probe list + app‑attest + executable‑hash self‑integrity |
| ~0x0BAC_xxxx | Unattributed “loaded‑image denylist” module (near JSONModel/Incognia region) | `[JAILBREAK] Suspicious library loaded: %@` + `cynject, RocketBootstrap, WeeLoader, ABypass, FlyJB, Cephei, Shadow, libcycript` | Scans loaded dyld image names |
| ~0x0E93_xxxx | Compact obfuscated denylist module (encrypted neighborhood) | `MSHookFunction`, `MSHookMessageEx`, schemes `cydia/sileo/filza/saily/dopamine`, `/basebin/jbinit`, `/basebin/jbrand`, `FRIDA_VERSION`, `LIBFRIDA_GADGET` | Modern all‑in‑one: schemes + roothide + frida + substrate + ellekit |

Other security‑relevant SDKs present (from `Revolut.security_symbols.txt` / dependencies / triage):

- **Seon** — dynamic `SeonSDK.framework` (`SEONFingerprint`, `SeonFraudPreventionVendor`, `RevolutFingerprintSeon`). Its **own** jb=9 / dbg=5 indicators live in the SeonSDK binary, not the host.
- **TrustKit** SSL pinning — bulk in `ExtensionsWrapper.framework` (tls=53); host has 45 references (`SSL pinning failed`, `com.datatheorem.trustkit`, `TSKSwizzleNetworkDelegates`).
- **Firebase / GoogleUtilities** — swizzlers (`GULSwizzler`, `AppDelegateSwizzler`) + Crashlytics debugger checks.
- **NFCPassportReader** — passport datagroup tamper detection.
- KYC/IDV frameworks (dynamic, low/no JB plaintext): **Onfido**, **Trustdock**, **Authada**, **ItrustEkyc**, **Fourthline** (static; OS‑compromise flags in host).
- **DexProtector / Licel** — only 2 faint `DexProtector` hits; product is `ios_runtime` (see below).

### Cross‑binary security‑string map (all 19 Mach‑Os, from triage)

```
Revolut (HOST)                          jb=114 dbg=24 integ=82 hook=18 tls=45   ← plaintext indicators here
Frameworks/SeonSDK                      jb=9   dbg=5  integ=5  hook=1  tls=0
Frameworks/ExtensionsWrapper            jb=1   dbg=0  integ=9  hook=9  tls=53   ← TrustKit pinning
Frameworks/TwilioVoice                  jb=0   dbg=0  integ=25 hook=0  tls=1
Frameworks/OpenSSL                      jb=0   dbg=0  integ=11 hook=0  tls=0
Frameworks/Onfido                       jb=0   dbg=0  integ=7  hook=0  tls=13
Frameworks/AuthadaAuthentication…       jb=0   dbg=0  integ=0  hook=0  tls=7
Frameworks/ios_runtime  (RASP)          jb=0   dbg=0  integ=0  hook=0  tls=0    ← ALL ENCRYPTED
PlugIns/*.appex (Wallet, Widget, …)     all 0
```

---

## 8. Correlation to `ios_runtime` RASP syscalls

`ios_runtime` performs the same checks the host SDK strings describe, but via **direct arm64 `svc #0` syscalls with the indicator strings kept encrypted**. Syscall frequency in the RASP reports (`RASP_FULL_REPORT.md`, `dp_syscall_map.py`): `sysctl`×36, `csops`×26, `access`×17, `getfsstat64`×11, `sysctlbyname`×10, `stat64`×6, `statfs`×2, `mmap`×3.

| `ios_runtime` syscall | Host plaintext indicator it maps to |
|---|---|
| `access()` ×17, `stat64()` ×6 | The **~101 jailbreak filesystem paths** (§1) — existence probes for `/Applications/Cydia.app`, `/var/jb/...`, MobileSubstrate dylibs, apt/dpkg, sshd, frida‑server |
| `getfsstat64()` ×11, `statfs()` ×2 | **Mount / root‑fs writability checks** — is `/` (or a suspicious mount) writable ⇒ jailbroken; corresponds conceptually to the `/private/var/stash`, `/basebin` bind‑mount artifacts |
| `csops()` ×26 | **Code‑signing / `CS_VALID` / get‑task‑allow** flags ⇒ host integrity strings `Code Signing`, `codeSigning`, `debugCodeSignal`, anti‑debug (replaces the *absent* `PT_DENY_ATTACH`/`csops` plaintext) |
| `sysctl()` ×36, `sysctlbyname()` ×10 | The **sysctl NAME strings** (§4): `kern.osversion`, `sysctl.proc_translated`, `hw.machine`/`hw.model`; also `KERN_PROC` → `P_TRACED` **anti‑debugger** flag (encrypted in `ios_runtime`; plaintext `P_TRACED` absent in host) |
| `mmap()` / `mprotect` | Self‑integrity / in‑memory code checks (paired with host `integrityHash`, `X-Integrity-Check`) |

**Division of labor:** host SDKs (Incode, Credolab, Incognia, Fourthline, …) do *high‑level, string‑visible* jailbreak/URL/attestation checks; `ios_runtime` does the *low‑level, string‑invisible* syscall‑based JB/anti‑debug/anti‑tamper enforcement. The absence of `PT_DENY_ATTACH`, `csops`, `P_TRACED`, `task_for_pid`, `DYLD_INSERT_LIBRARIES`, and Frida thread‑names as host plaintext is the fingerprint of that split.

---

## Appendix — 30 most telling strings

```
/Users/ivan/code/IncdOnboarding-revolut/…/IncdOnboardingManager+JailbreakDetection.swift
The device's jailbreak was detected
Jailbreak detection is limited. Please add all URL Schemes to Info.plist file:
[JAILBREAK] Suspicious library loaded: %@
/var/jb/.installed_dopamine        /var/jb/usr/lib/ellekit.dylib      /basebin/jbinit
/var/containers/Bundle/Application/trollstore                        systemhook.dylib
roothideinit.dylib                 /var/checkra1n.dmg                 /.installed_unc0ver
/Library/MobileSubstrate/CydiaSubstrate.dylib                        /usr/lib/libhooker.dylib
/etc/apt/undecimus/undecimus.list  /usr/sbin/frida-server            frida_agent_main
FridaGadget    LIBFRIDA_GADGET     FRIDA_VERSION    MSHookFunction    MSHookMessageEx
cydia://package/com.example.package   sileo://   zbra://
com.incognia.jailbreak_suspect_urls   com.incognia.can_open_cydia_url
sysctl.proc_translated             kern.osversion                    hw.machine
com.incognia.common.core.executable.hash                            passportDataNotTampered
isOsCompromised (FourthlineSDK)    KaTampered / tamperSeverityLevel  X-Integrity-Check
DeviceIntegrityCheck / generateAppAttestChallenge / GACAppAttestProvider
skipAdvancedJailbreakValidation    key_disableJailbreakDetection     jailbreakDetectionDisabled
```
