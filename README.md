# TAOYAO Kernel 6.12

Experimental Linux 6.12.96 kernel build for Xiaomi 12 Lite 5G (TAOYAO / SM7325).

This repository contains public-source build automation and review-only patches. It fetches the GPL kernel source from [Meddax/taoyao-kernel-6.12](https://github.com/Meddax/taoyao-kernel-6.12) at commit `3a368eee1e16fc9193cb7c29ddf35577b4849959`. Upstream license notices are retained. No proprietary ROM, vendor firmware, device calibration, account secrets, or private signing key is included.

K009.1.4: isolated candidate with four conditional module softdep patches, built-in module metadata, and same-build module signature verification. All artifacts are NOT-FLASHABLE. Compilation and signature checks do not establish hardware or stock HAL compatibility. No boot image or device flashing procedure is provided.

[Builds](../../actions)
