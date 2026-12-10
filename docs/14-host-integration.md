# Host app integration

How the analysed app (main executable, 5 app extensions, embedded frameworks)
interacts with `ios_runtime`, based on static inspection of the app bundle.

## Linking

* The main executable links `@executable_path/Frameworks/ios_runtime.framework/ios_runtime`.
* All app extensions (`IntentsExtension`, `NotificationService`,
  `WalletAuthExtension`, `WalletExtension`, `Widget`) link it weakly via `@rpath`.
  The protector therefore also runs inside extension processes; this is why the
  bundle HMAC set (tag `0x23`) contains entries for the extensions.
* The public header (`Headers/ios_runtime.h`) declares only
  `VTeeVersionNumber` and `VTeeVersionString`. There is no compile-time API.

## Use of the runtime API

| Item | Found in host binaries |
|---|---|
| `RtcStatus` class name | no |
| `getJWT:`, `linkUser:` selectors | no |
| protector-specific getters (`rootCategory1`) | no |
| `dxpid` (installation id key) | no |
| `agree.dxp` (rooted-alert consent file) | no |
| protector telemetry files (`.dexp-queue`, `pb-*.pb`, `dpat.*`) | no |

`RtcStatus` is created at runtime, so the host could only reach it through
`NSClassFromString`/`objc_getClass` with the literal name; no such string exists
in the main executable, the extensions or the frameworks. In this build the
host app does not query the protector state, does not request attestation
tokens and does not read the protector's files. All enforcement happens inside
`ios_runtime` (block screen, container wipe) and all reporting goes from
`ios_runtime` directly to the vendor endpoint.

The strings `manualInstall` and `customFirmware` do appear in the host, but as
values of an unrelated protobuf enum in the app's own analytics schema
(`rootDetection`, `integrityCheck`, `captchaCheck`, `manualInstall`,
`customFirmware`, `activePhoneCall`, `inactivityLock`, `customOs`, `customKeys`,
`unlockedBootloader`, `developerMode`, `kaTampered`, `kaInvalidCertChain`,
`kaUntrustedRootKey`, `kaRevokedCert`, `emulator`). The key-attestation and
bootloader values show that this schema is shared with the Android client and
describes server-side security verdicts, not `RtcStatus` bits.

## `getJWT:` attestation token

The KEK for the JWE is unwrapped by white-box 2 from the 80 bytes at
`0x1BC8F8`. In this build that buffer is the DexProtector placeholder pattern
(`1f1f1f1f 2f2f2f2f … 8d8d8d8d`), it has no writers in the image, and the RFC 5649
integrity check fails, so `getJWT:` cannot produce a valid token. Combined with
the absence of any `getJWT:` reference in the host, the attestation-token
feature is unused in this build. The white-box key needed to unwrap a
provisioned blob is documented in [09-whitebox-aes.md](09-whitebox-aes.md).

## Protected resource files (tag `0x25`)

Two entries, both pointing at the app's secrets bundle (the main app and the
App Clip path). They are decrypted transparently by the `read` / `pread` /
`mmap` interposes and the NSData/NSFileManager swizzles described in
[03-crypto.md](03-crypto.md). The contents of these files are the app vendor's
secrets and are intentionally not decrypted or published here.

## Other runtime protection in the host

The host ships additional, independent checks that are not part of
DexProtector, for example jailbreak heuristics from third-party SDKs (Incognia
suspect-URL lists, the identity-verification SDK's jailbreak detection,
`/var/jb/usr/lib/libjailbreak.dylib`-style path lists), a
"suspicious library loaded" check, and Crashlytics' debugger detection. These
are out of scope for this repository.
