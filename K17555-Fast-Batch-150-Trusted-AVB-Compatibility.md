# K17555 Fast Batch 150 — Trusted AVB Signing Compatibility

**Status: BLOCKED — device-trusted authorization not established.**  
Target: Xiaomi 12 Lite (TAOYAO), Linux 6.12.96-taoyao. No device writes, signing, key enrollment, verification-policy changes or rebuild were performed.

## Reused verified evidence

| Evidence | Result |
|---|---|
| FB145.2 verified original vendor_boot | OTA 48/48 operations, partition hash and stock AVB checks passed |
| FB147 | Original fstab restored, selected native DT property matches verified stock, 40 primary and 18 recovery modules preserved |
| FB148 (masIVmNE) | TAOYAO reported by Fastboot; secure=yes, unlocked=yes; candidate payloads fit actual A/B partition capacities |
| FB149 (xpkKiTWn) | Stock boot, vendor_boot and dtbo hashes match original vbmeta; avbtool verified the top-level RSA2048 signature against its embedded key; full stock chain verification stopped at an unprovided chain expectation |
| Final candidate images | boot f9026de327eecb9f9065bd894d6c42056c7474f18ee6874540746b5cf8da519a; vendor_boot c079b3c91668f5b29d7eb9e2b6f1e2aa2a44415dc3835c0389722b109129a891; unsigned inspection fixtures only |

## Compatibility determination

- AOSP makes user-configurable Verified Boot trust optional. An unlocked bootloader does not demonstrate a device accepts a user-authorized signing trust anchor.
- Public Xiaomi support material reviewed discusses bootloader unlocking and security risks, but does not establish a supported user-configurable AVB trust anchor for TAOYAO. This absence of documentation is not proof of hardware impossibility.
- The original embedded public key is not a signing credential. Stock signatures do not authenticate the modified native images.
- No manufacturer-authorized signing service or documented device-supported owner trust process has been supplied.
- Do not infer bootloader acceptance or physical DTB/DTBO selection behavior from the offline image checks. SELinux and FBE runtime are not verified.

## Completion gate

Obtain model-specific confirmation of a supported trusted signing route, or a manufacturer-authorized signing workflow. Independently validate the relevant trust anchor through supported device mechanisms; do not share private keys. Only then evaluate the authenticated candidate chain and a separately authorized runtime test.

Until such evidence is supplied, the two FB148 inspection images must remain NOT FLASHABLE. Do not change AVB, SELinux, FBE or bootloader state to manufacture a passing result. No further repeat of the closed offline DTBO, capacity or stock payload checks is needed absent changed inputs.

## Sources reviewed

- Android Open Source Project, Device state and user-settable root of trust: https://source.android.com/docs/security/features/verifiedboot/device-state
- Android Open Source Project, Android Verified Boot 2.0: https://android.googlesource.com/platform/external/avb/+/android17-release/README.md
- Xiaomi support, firmware modification and security risks: https://www.mi.com/global/support/faq/details/KA-523727/
