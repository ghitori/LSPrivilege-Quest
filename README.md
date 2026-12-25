# LSPrivilege-Quest

[中文](README_ZH.md)

LSPrivilege-Quest is a Quest 3 / Quest 3S (untested) kernel privilege-escalation app that obtains temporary root and hands control to KernelSU. Kernel-dependent configuration is loaded at runtime from HOCON profiles.

## Backends

| Backend | Vulnerability | Matching | Notes |
|---|---|---|---|
| `dirty_frag` | CVE-2026-43284 | `kernel_version = "5.10.240"` | Dirty Frag exploit chain; no Shizuku required. |
| `cve_2026_143466` | CVE-2026-143466 | `build_id` + `uname_exact` | UAR chain; requires Shizuku (shell UID) for tracefs access. |

## Usage

1. Install [KernelSU](https://github.com/tiann/KernelSU) (the only supported root solution).
2. Install and open LSPrivilege-Quest.
3. Select an exploit strategy (or keep Auto) and tap **Run**.

If KernelSU already owns root in the current boot, the app shows the root status and skips the exploit.

## Build

Requires the Android NDK, Rust, Gradle, and Python 3. `ksud` is downloaded during the build.

```sh
python3 build.py apk --release
python3 build.py test --native --dataflow --kotlin
python3 build.py profiles
```

Profiles live in `app/src/main/assets/kernel_profiles/`. See the [handover guide](docs/development/HANDOVER.md) and [native core](userspace/core/README.md) for development details.

## Credits and license

- [`kernel/`](kernel/README.md) is licensed under [GPL-2.0-only](kernel/LICENSE).
- All other parts are licensed under [GPL-3.0-or-later](LICENSE).
- This fork is based on [LSPosed/LSPrivilege](https://github.com/LSPosed/LSPrivilege).
- KernelSU integration relies on [tiann/KernelSU](https://github.com/tiann/KernelSU).
- Dirty Frag (CVE-2026-43284) is based on [diabl0w/DFRoot](https://github.com/diabl0w/DFRoot).
- UAR (CVE-2026-143466) is based on [RebirthRoot](https://github.com/xplicit-dev/RebirthRoot).
