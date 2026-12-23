# LSPrivilege

[中文](README_ZH.md)

LSPrivilege is an Android kernel privilege-escalation app for gaining temporary root on supported kernels and handing off to a root manager such as KernelSU or APatch. Kernel-dependent addresses, offsets, slab geometry, event IDs and route tuning are loaded at runtime from HOCON profiles resolved into PRIV1 v2 binary sections; the native runtime contains no compiled-in target addresses.

## Issue maintenance rules

- **Standalone device support requests are out of scope.** Requests to add a device, kernel, or profile, questions about support timelines, and requests for kernels that have patched the vulnerability used by the current exploit may be closed as not planned.
- Device-specific failure reports require an in-scope kernel and a profile parsed from that device's OTA/image. Include your device model, OS/build version, full `uname -r` output, parsing result, and relevant failure logs.
- Search [open and closed issues](https://github.com/LSPosed/LSPrivilege/issues?q=is%3Aissue) before filing.

## Backends

| Backend | Vulnerability | Matching | Notes |
|---|---|---|---|
| `dirty_frag` | CVE-2026-43284 | `kernel_version = "5.10.240"`; exploit core assets by kernel version series | Patches page cache, triggers vendor module loading, hands off to the bundled `ksud late-load --kmi <kmi>` selected by kernel series. Requires an app-UID XFRM ESP-in-UDP transform created by the app. |
| `cve_2026_143466` | CVE-2026-143466 | `uname_exact` with full hash in profile id; exploit core assets by kernel version series | UAR chain using tracefs/socket reclaim; requires shell UID access to tracefs (Shizuku or equivalent uid 2000 session) and the same scheme/kernel-series-bound `ksud` handoff after root. |

Both backends carry their complete kernel configuration in their own PRIV1 v2 route section (`route.dirty_frag` and `route.cve_2026_143466`). Bundled artifacts are bound to the scheme and kernel major.minor series, for example `assets/dirty_frag/5.10/` and `assets/uar143466/5.10/`; every 5.10 kernel shares the same module/ksud set. The bundled Dirty Frag profile matches `kernel_version = "5.10.240"`, so it applies to that kernel number regardless of the `-g...` suffix. The UAR profile uses strict `uname_exact = "5.10.240-g55be3759aea4"` and carries the full hash in its id/file name (`uar143466-quest3-5.10.240-g55be3759aea4`), because its offsets are build-specific. Exploit core assets (`ksud`, `dirty_frag.ko`, `root_payload`, etc.) are selected by kernel version series (`5.10`) under `assets/<scheme>/<version>/`.

## Use the app

1. Install a root manager APK from [KernelSU](https://github.com/tiann/KernelSU), [SukiSU Ultra](https://github.com/SukiSU-Ultra/SukiSU-Ultra), [BakaSU/ReSukiSU](https://github.com/Baka-SU/BakaSU), [KowSU](https://github.com/KOWX712/KernelSU), or [APatch](https://github.com/bmax121/APatch).
2. Install the LSPrivilege APK and open it.
3. Choose the strategy (or leave automatic), then tap **Run**.

Dirty Frag runs from the app UID and needs no Shizuku. CVE-2026-143466 requires a shell-UID process with tracefs access; enable Shizuku, start it over ADB, and grant access from LSPrivilege's status card.

## Add a kernel profile

Bundled profiles live under `app/src/main/assets/kernel_profiles/` and are registered in `index.conf`. A schema v2 strategy declares `pipeline`, `match`, `strategy`, and the backend-specific `route.<token>` configuration. Hex and decimal values are accepted; unsigned 64-bit values preserve their bit pattern.

```sh
python3 build.py profiles     # export HOCON -> PRIV1 .bin under build/kernel-profiles/
```

The app resolves the same HOCON in profile-core and passes PRIV1 v2 to the native process. To target another kernel, derive that kernel's symbols/offsets/slab parameters and add a new profile; do not hardcode them in the native exploit sources.

## Command-line tools

<details>
<summary>Run the native binary with an exported profile</summary>

Requires the Android NDK, `make`, Gradle, and ADB. For the UAR backend, push `root_payload`, `ksud` and `ksu_kmi` into `uar143466/` under the same work directory; for Dirty Frag, use the app (it creates the XFRM transform and stages artifacts).

```sh
python3 build.py userspace
python3 build.py profiles
adb push build/jniLibs/arm64-v8a/liblsprivilege.so /data/local/tmp/lsprivilege/liblsprivilege.so
adb push build/kernel-profiles/<id>.bin /data/local/tmp/profile.bin
adb shell chmod 755 /data/local/tmp/lsprivilege/liblsprivilege.so
adb shell 'cd /data/local/tmp/lsprivilege && LSPRIVILEGE_HOME=$PWD ./liblsprivilege.so --load-prebuilt-profile /data/local/tmp/profile.bin'
```

</details>

<details>
<summary>Build and run the offset extractor</summary>

Requires Rust. The extractor accepts a boot image, a full OTA ZIP, or an HTTP(S) URL.

```sh
python3 build.py extract
build/extract/release/lsprivilege-extract boot.img --xbl-config xbl_config.img --format conf --out profile.conf
```

</details>

## Reference

- [Native core](userspace/core/README.md) and [adding a component](docs/development/adding-a-component.md)
- Profile values and schema live in the app assets and profile-core codec.

## Credits and license

- Files under [`kernel/`](kernel/README.md) are licensed under [GPL-2.0-only](kernel/LICENSE).
- All other parts of this repository are licensed under [GPL-3.0-or-later](LICENSE).
- Dirty Frag (CVE-2026-43284) is based on diabl0w/DFRoot; integrated `ksud` comes from ghitori/quest3su_kernel_module; the UAR exploit is ported from the CVE-2026-143466 reference research and RebirthRoot.
