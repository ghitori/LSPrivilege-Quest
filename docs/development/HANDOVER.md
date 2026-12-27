# LSPrivilege-Quest Handover README

This document is the handover reference for the exploit runtime, dynamic
configuration pipeline, bundled artifacts, and extension points in
LSPrivilege-Quest. It covers the two maintained Quest 3 backends:

- Dirty Frag (CVE-2026-43284): backend/route token `dirty_frag`
- UAR (CVE-2026-143466): backend/route token `cve_2026_143466`

Quest 3S is listed as untested. Other devices should be handled in the
upstream LSPrivilege project.

## 1. End-to-end pipeline

```text
HOCON profile (assets/kernel_profiles/<strategy>.conf)
  -> profile-core parser/validator (SchemaNormalizer + BackendProfileSpec)
  -> resolved profile values (ProfileResolver/ProfileMerger)
  -> NativeProfileDocument (PRIV1 v2 binary)
  -> liblsprivilege.so (--lsprivilege-app-call or --load-prebuilt-profile)
  -> main.cpp decode + runtime config
  -> component catalog selection
  -> Pipeline<Direct, Backend, Route>
  -> backend loads staged artifacts/runtime files
  -> C exploit engine
  -> StageResult::Done / exit code 0
```

Runtime configuration is profile-driven. The native binary does not contain
Quest 3 kernel addresses, offsets, trace event IDs, or slab geometry. It reads
them from the PRIV1 v2 route section of the selected profile.

## 2. File map

### Kotlin profile-core and app

| Path | Responsibility |
| --- | --- |
| `app/profile-core/.../data/component/ComponentKind.kt` | Frontend/backend ids and availability (`direct`, `dirty_frag`, `cve_2026_143466`). |
| `app/profile-core/.../data/route/RouteKind.kt` | Route wire ids and tokens. |
| `app/profile-core/.../data/route/ExploitRouteConfig.kt` | Route field key lists mirroring the native field tables. |
| `app/profile-core/.../data/NativeProfile.kt` | PRIV1 v2 encoder/decoder, component ids, route section naming. |
| `app/profile-core/.../data/profile/SchemaNormalizer.kt` | Parses schema v2 HOCON strategy descriptors and match rules. |
| `app/profile-core/.../data/profile/BackendProfileSpec.kt` | Per-backend validation, required route fields, run-step labels, registry. |
| `app/profile-core/.../data/profile/ProfileResolver.kt` | Route-aware value lookup and validation entry point. |
| `app/profile-core/.../data/profile/ProfileExporter.kt` | Exports built-in HOCON strategies to PRIV1 `.bin` files. |
| `app/profile-core/.../data/profile/StrategyModel.kt` | Match rules (`uname_exact`, `build_id`, `kernel_version`, etc.) and strategy ordering. |
| `app/src/main/kotlin/.../data/ExploitArtifactStager.kt` | Copies backend `assets/<scheme>/` artifacts, shared `assets/ksud_launcher/ksud_launcher`, and universal `assets/ksud/ksud` into the native workDir; resolves the build-id KMI from `assets/ksud/kmi_map.tsv` and stages `ksu_kmi`. |
| `app/src/main/kotlin/.../data/DirtyFragXfrmSession.kt` | Creates the app-UID XFRM transform and writes `dirty_frag/xfrm.bin`. |
| `app/src/main/kotlin/.../data/AndroidLSPrivilegeRepository.kt` | Strategy execution, staging, direct native process launch, logging, XFRM lifetime. |
| `app/src/main/kotlin/.../data/AndroidProfileConfigController.kt` | Resolves strategies into app config and native profile bytes. |
| `app/src/main/kotlin/.../shizuku/LSPrivilegeUserService.kt` | Shell-UID execution path used by UAR; selects a writable shell-labeled workDir. |
| `app/src/main/kotlin/.../ui/LSPrivilegeViewModel.kt` | Loads selected strategy config for UI validation and run gating. |

### Native runtime

| Path | Responsibility |
| --- | --- |
| `userspace/core/main.cpp` | Entry point, stdin/file PRIV1 decode, runtime init, selection and exit-code mapping. |
| `userspace/core/profile/model.h` | Native wire/transport structures including `lspriv_dirty_frag_config` and `lspriv_uar143466_config`. |
| `userspace/core/profile/binary.cpp` / `binary.h` | PRIV1 v2 section parser/serializer and component validation. |
| `userspace/core/profile/dirty_frag_config.h` | Dirty Frag runtime config fields. |
| `userspace/core/profile/uar143466_config.h` | UAR runtime config fields. |
| `userspace/core/route/component_catalog.hpp` | Single availability/dispatch authority. |
| `userspace/core/route/pipeline.hpp` | Compile-time pipeline and backend/frontend result mapping. |
| `userspace/core/route/orchestrator.hpp` | Dispatches catalogued combinations to concrete pipelines. |
| `userspace/core/session/exploit_session.hpp` | Process-owned session state, including both engine state structs. |
| `userspace/core/session/backend/dirty_frag_backend.cpp` | Loads Dirty Frag runtime/artifacts, writes prefs, starts engine. |
| `userspace/core/session/backend/cve_2026_143466_backend.cpp` | Validates UAR config/artifacts, reads the staged `ksu_kmi` file into engine state, starts UAR engine. |
| `userspace/core/session/backend/dirty_frag/engine.c` | Dirty Frag page-cache/ELF-hook/LKM handoff engine. |
| `userspace/core/session/backend/dirty_frag/bootstrap.c` | Post-exploit bootstrap that reads prefs and the staged `ksu_kmi` file, then runs `ksud late-load`. |
| `userspace/core/session/backend/cve_2026_143466/engine.c` | UAR tracefs/slab/oracle/ptrace engine. |
| `userspace/core/session/backend/cve_2026_143466/root_payload.c` | Root payload injected into a root process; provides root shell and runs ksud handoff. |
| `kernel/dirty_frag/dirty_frag.c` | Dirty Frag helper LKM source. |

### Profile and asset layout

```text
app/src/main/assets/
├── kernel_profiles/
│   ├── index.conf
│   ├── dirty_frag-quest3-5.10.240.conf
│   └── uar143466-quest3-<build-id>.conf (for example 52345320035400520)
├── dirty_frag/
│   ├── bootstrap
│   ├── dirty_frag.ko
│   └── splicehelper
├── uar143466/
│   └── root_payload
└── ksud_launcher/
    └── ksud_launcher
```

`build.py` generates two release assets under `build/assets/ksud/`:

- `ksud`: the universal multi-CRC binary from `ghitori/ksud-quest3`, with one
  embedded `<crc>_kernelsu.ko` per CRC group.
- `kmi_map.tsv`: `build_id<TAB>crc_fingerprint` rows derived from
  `rom_crc_map.csv`, restricted to modules embedded in the downloaded `ksud`.

Backend assets are shared per exploit scheme and are not bound to a kernel
version; kernel compatibility is gated by profiles, so an incompatible kernel
has no profile and never reaches staging. The shared launcher is stored at
`assets/ksud_launcher/ksud_launcher`. At staging time the app maps
`Build.VERSION.INCREMENTAL` through `kmi_map.tsv` and writes `ksu_kmi` next to
the backend artifacts; an unmapped build id fails staging with a clean skip.

## 3. Configuration and matching logic

### 3.1 HOCON strategy

A strategy is a schema v2 document with:

```hocon
schema_version = 2
id = "..."
title = "..."
pipeline {
    frontend = "direct"
    backend = "dirty_frag"        # or "cve_2026_143466"
}
match {
    # one of the match forms, described below
}
strategy {
    tier = "exact_verified"
    priority = 110
    auto_probe = true
    stop_chain_on_dirty = true
    recommend_shizuku = false
}
route {
    dirty_frag { ... }            # or cve_2026_143466 { ... }
}
```

Registered strategies are listed under `strategies` in `index.conf`. Export:

```sh
python3 build.py profiles
```

The exporter shares the same `SchemaNormalizer`, `ProfileMerger`,
`ProfileResolver`, and `NativeProfileDocument` as the app, so validation and
PRIV1 serialization stay aligned.

### 3.2 Match rules

`StrategyMatchRule` supports:

- `uname_exact = "5.10.240-g55be3759aea4"`: strict full `uname -r` equality.
- `build_id = "52345320035400520"`: strict Android `Build.VERSION.INCREMENTAL`
  equality (Quest 3 internal ROM build id). Used by UAR to select the
  build-specific offset profile; generated UAR profiles also keep
  `uname_exact` as an AND-ed consistency check.
- `kernel_version = "5.10.240"`: matches the numeric kernel release prefix
  and ignores a different `-g...` suffix. Also accepts two components such as
  `"5.10"` to match a kernel series. Used for Dirty Frag, which does not need
  per-build offsets.
- `kernels` KMI ranges, SDK bounds, security-patch bounds, brand exclusions,
  and `any` for generic/fallback strategies.

All populated match fields are AND-ed; `build_id` and `uname_exact` together
are the device-specific gate for UAR. Do not silently apply build-specific
offsets to a different ROM build or kernel hash.

Current profiles:

- Dirty Frag matches `kernel_version = "5.10.240"`.
- UAR matches `build_id` plus `uname_exact` and uses
  `uar143466-quest3-<build-id>` as its id/file name.

### 3.3 Route sections and field synchronization

PRIV1 v2 route sections are flat `key -> u64` maps; presence is key
existence. Unsupported/foreign route sections are ignored by the native
parser.

- `route.dirty_frag` fields:
  `vendor_target_index`, `hook_target_index`, `patch_retry_limit`,
  `patch_retry_delay_us`, `marker_timeout_ms`, `trigger_delay_us`,
  `disable_modules`.
- `route.cve_2026_143466` fields: 57 fields grouped as link symbols,
  KASLR/address-space geometry, trace event IDs, task/cred/sock/skb/ipv6_pinfo
  offsets, TCPv6 slab geometry, UDS geometry, and fake-object offsets.

When adding or changing a field, update all of:

1. `userspace/core/profile/<backend>_config.h`
2. `userspace/core/profile/model.h`
3. `userspace/core/profile/binary.cpp` field table/section name
4. `app/profile-core/.../data/route/ExploitRouteConfig.kt`
5. `NativeProfile.kt` route section name
6. `BackendProfileSpec.kt` required fields/validation
7. profile HOCON files and tests

Do not bump the PRIV1 wire version for a route-private field. Do not add new
configuration environment variables.

Unsupported values/artifacts fail closed as `CleanSkip`/`CleanFailure` or
`Failed`; `main.cpp` maps `Done` to exit 0.

## 4. App execution path

### 4.1 Direct path (Dirty Frag)

1. `AndroidLSPrivilegeRepository.executeSingleAttempt` resolves the selected
   strategy and obtains PRIV1 bytes from `AndroidProfileConfigController`.
2. The app forces Dirty Frag onto the direct path (`useShizukuEffective` is
   false for `DirtyFrag`).
3. `ExploitArtifactStager` copies backend `assets/dirty_frag/*`, the shared
   launcher, and the universal `ksud` asset to `<workDir>/dirty_frag/*`, and
   writes the resolved build-id KMI to `<workDir>/dirty_frag/ksu_kmi`.
4. `DirtyFragXfrmSession.start()` creates an `IpSecTransform` with AES-CBC,
   an UDP encapsulation socket, and a sender port, writes
   `<workDir>/dirty_frag/xfrm.bin` (little-endian: encap port, sender port,
   SPI, 32-byte key).
5. `liblsprivilege.so --lsprivilege-app-call --enable-status-record` is launched
   with `LSPRIVILEGE_HOME=<workDir>`, and PRIV1 bytes on framed stdin.
6. The XFRM session remains open until the native process exits.

### 4.2 Shizuku path (UAR)

1. `LSPrivilegeUserService` runs as uid 2000 with `Seccomp: 0`.
2. It starts Shizuku's dedicated workDir at
   `/data/local/tmp/lsprivilege-runtime` (fallback
   `/data/local/tmp/lsprivilege-run-<pid>`). It must not reuse a pre-existing
   unlabeled directory; old `/data/local/tmp/lsprivilege` directories can be
   inaccessible to the shell domain.
3. It stages backend `assets/uar143466/*`, the shared launcher, and the
   universal `ksud` asset into `<workDir>/uar143466/*`, and writes the resolved
   build-id KMI to `<workDir>/uar143466/ksu_kmi`.
4. It runs the native binary with `LSPRIVILEGE_HOME` and profile bytes.
5. UAR needs shell-UID tracefs access; a normal app-UID process cannot complete
   Stage 0.

`--enable-status-record` is passed by the app, but the two new backends
currently do not emit per-step `PRIV_STATUS` events. Their native logs are
still streamed to the app; adding `support::run_state` calls would populate the
persisted step file if step-level UI status is needed later.

## 5. Dirty Frag runtime flow

### 5.1 Inputs

From `route.dirty_frag`:

- `vendor_target_index`: index into the ordered vendor target list in
  `dirty_frag/engine.c` (default `0` = `/vendor/lib64/libbinderdebug.so`).
- `hook_target_index`: `0` prefers `libc++`, non-zero prefers `libbase`.
- `patch_retry_limit` (1..32), `patch_retry_delay_us`,
  `marker_timeout_ms`, `trigger_delay_us`.
- `disable_modules`: written by the backend into
  `<workDir>/dirty_frag/prefs.xml` and consumed by bootstrap.
- Auto soft reboot is not route config: the app switch is carried in
  `meta.soft_reboot`; `ExploitArtifactStager` writes a `soft_reboot` flag file
  in the workDir only when enabled. The shared staged `ksud` launcher forwards
  to `ksud.real` and, after successful `late-load`, runs `ksud.real soft-reboot`
  asynchronously. Exploit payloads contain no soft-reboot logic.

From staged workDir:

- `xfrm.bin` from `DirtyFragXfrmSession`
- `dirty_frag.ko` and `splicehelper` loaded by the backend into engine state
- `bootstrap`, `ksud`, `ksud.real`, `ksu_kmi` staged for later handoff.

### 5.2 Engine sequence

1. `dirty_frag_backend` validates config and files, writes `prefs.xml`, sets
   `ExploitSession.dirty_frag_state`, and calls `lspriv_dirty_frag_run()`.
2. The engine patches `/apex/com.android.runtime/bin/crash_dump64` page cache
   with the splice helper using XFRM CBC writes.
3. It patches the selected vendor library page cache with `dirty_frag.ko`.
   Vendor reads go through the patched crash_dump helper; `read_vendor_content`
   verifies both child status and a 16-byte read, retrying transient helper
   failures.
4. It parses `libc++.so` / `libbase.so` ELF symbol tables to find the hook and
   code-cave offsets, then patches shellcode and trampoline.
5. It triggers the hook by creating an orphan process; init reaps it and the
   hooked library executes the embedded shellcode/LKM loading path.
6. The kernel module starts `bootstrap` via usermode helper. Bootstrap reads
   `prefs.xml` and `ksu_kmi` (failing with `/dev/dfme3` if the KMI file is
   missing or invalid), optionally disables modules, and runs
   `ksud late-load --kmi <kmi>`; the shared `ksud` launcher handles optional
   `soft_reboot` after successful late-load.
7. The engine restores the libc++ trampoline/shellcode and reports success
   when the marker sequence reaches the expected final marker.

### 5.3 Dirty Frag constraints and extension notes

- Dirty Frag does **not** need kernel address/struct offsets in HOCON. The LKM
  resolves kernel symbols dynamically and the engine resolves userspace ELF
  hook offsets dynamically.
- The LKM is still a kernel ABI-specific binary. Source is in
  `kernel/dirty_frag/`; build it against the target kernel tree, strip it, and
  place it in `assets/dirty_frag/dirty_frag.ko`. The target KernelSU module is
  selected from the staged `ksu_kmi` CRC fingerprint, so a ROM update needs no
  native KMI constant change.
- The vendor target list is fixed in `dirty_frag/engine.c`; extend it there if
  a new device uses another vendor library.
- `libc++`/`libbase` hook discovery assumes ELF symbol tables on the target
  image. Missing symbols select the fallback hook target; both failing returns
  a patch failure.

## 6. UAR runtime flow

### 6.1 Inputs

`route.cve_2026_143466` supplies all 57 parameters. `BackendProfileSpec`
requires every field to be present and non-zero. The backend additionally
requires these staged files under `<workDir>/uar143466/`:

- `root_payload` (executable)
- `ksud` (executable)

The backend sets `ExploitSession.uar143466_state` paths, loads the staged
`ksu_kmi` file into `state->ksu_kmi` (clean skip when missing/invalid), and
calls `lspriv_uar143466_run()`.

### 6.2 Engine sequence

1. Safe mode is fixed enabled in the integrated engine.
2. The engine calibrates tracefs events, sets up tcp6 trigger sockets, and
   uses UDS/order-3 reclaim geometry from the profile to leak the credential
   pointer and KASLR slide.
3. It collects oracle pages, builds fake skb/socket/proto objects in UDS pages,
   and uses the netlink/socket reclaim to write cred capabilities and SELinux
   state.
4. `root_via_ptrace` finds a root process (`ueventd` first, then other
   preferred targets), injects `root_payload` via ptrace `execve`, and waits
   for the marker file.
5. `root_payload` writes `uid/euid` and `listen=ok`, runs
   `ksud late-load --kmi <kmi>` from a forked child in the `init` exec
   context, and appends `ksu=ok` or `ksu=fail rc=...`. It also opens a root
   shell listener on loopback port 14444.
6. The engine only accepts success when the marker contains both `listen=ok`
   and `ksu=ok`. On success, the parent forks a keeper child that holds the
   UDS/socket resources and returns 0 to the backend; the parent process may
   exit without rerunning fake destructors.

### 6.3 UAR constraints and failure behavior

- UAR requires shell UID/tracefs access (Shizuku path).
- Kernel offsets and trace event IDs are build-specific; keep per-build-id UAR
  profiles (`uar143466-quest3-<build-id>`) with matching `build_id` and
  `uname_exact`.
- The KMI is the CRC fingerprint mapped from the system build id at staging
  time; `ksud` is universal across backends and embeds every supported CRC
  module, while the launcher is shared.
- `ROOTED_FLAG` and `ROOTED_FLAG.ksud.log` under `uar143466/` are diagnostic
  outputs. The engine expects `ksu=ok`; a failed handoff reports failure.
- If an engine failure occurs after fake-page resources were installed, normal
  process teardown can corrupt kernel state; success uses the keeper process.
  Preserve the resource-holding behavior when modifying the success path.

## 7. How to extend

### 7.1 Add another kernel build/device for an existing scheme

1. Confirm the target kernel is vulnerable and meets config requirements.
2. For Dirty Frag:
   - Build `kernel/dirty_frag/dirty_frag.c` against the target kernel tree.
   - Strip and put it in `assets/dirty_frag/dirty_frag.ko`.
   - Copy/adapt `bootstrap` and `splicehelper` under `assets/dirty_frag/`
     when the target vendor image differs.
3. For UAR:
   - Derive all 57 values from the target `vmlinux`/`System.map` and on-device
     tracefs probe, including trace event IDs and slab geometry.
   - Put `root_payload` under `assets/uar143466/` (shared by profiles; kernel
     compatibility is enforced by the profile match).
4. `ksud` is not stored in the repository. `build.py` downloads the multi-CRC
   `ksud` and `ksud_table.csv` from the `ghitori/ksud-quest3` release
   (`KSUD_PROJECT_URL` / `KSUD_TAG`), refreshes `ksud` when the table changes,
   and downloads `rom_crc_map.csv` to stage `build/assets/ksud/ksud` plus
   `build/assets/ksud/kmi_map.tsv`. When a new ROM CRC group is added to
   `ksud-quest3`, its release must be rebuilt so the new build id maps to an
   embedded module; until then unmapped build ids fail staging cleanly. The
   shared launcher stays at `assets/ksud_launcher/ksud_launcher` and is not
   version-bound.
5. Add a schema v2 strategy under `app/src/main/assets/kernel_profiles/`:
   - Dirty Frag can match `kernel_version = "<major.minor.patch>"`.
   - UAR must use the internal ROM `build_id` (plus `uname_exact`) and an id/file
     named `uar143466-quest3-<build-id>`.
6. Register it in `index.conf` and run `python3 build.py profiles`.
7. Run host/Kotlin tests and cold-device verification before marking supported.

### 7.2 Add a new exploit backend

Touchpoints:

1. `app/profile-core/.../component/ComponentKind.kt`: `BackendKind` wire id/token.
2. `app/profile-core/.../route/RouteKind.kt` and `ExploitRouteConfig.kt`: route
   token and field list.
3. `NativeProfile.kt`: backend/route id validation and route section name.
4. `BackendProfileSpec.kt`: validation, required fields, capabilities, steps.
5. `StrategyModel.kt`/`SchemaNormalizer.kt` if a new match form is needed.
6. Native:
   - `profile/<backend>_config.h`, `profile/model.h`
   - `profile/binary.cpp` field table + route section validation
   - `route/component_catalog.hpp`, `route/backend_policy.hpp`,
     `route/backend_contract.hpp`, `route/route_policy.hpp`
   - `route/orchestrator.hpp` pipeline branch
   - `session/backend/<backend>_backend.{hpp,cpp}` and engine files
   - `session/exploit_session.hpp` state owner
   - `userspace/Makefile`, `build.py` source lists if C/C++/ASM changes
7. App: `ExploitArtifactStager.kt`, `AndroidLSPrivilegeRepository.kt`,
   `DirtyFragXfrmSession`-equivalent runtime bridge if required.
8. Tests: route/component catalog, backend contract, binary profile, profile
   validation, artifact staging.

Keep all mutable engine state in `ExploitSession`; do not introduce mutable
globals outside `g_exploit_session`/`g_direct_map_end`.

## 8. Build and verification commands

```sh
python3 build.py userspace
python3 build.py lint
python3 build.py test --native --dataflow --kotlin
python3 build.py profiles
python3 build.py apk --skip-native   # native already built
```

For a full APK build with the Rust extractor, use `python3 build.py apk`
(requires the Android Rust target and extractor dependencies).

Before changing attack-path code, compare disassembly against a confirmed
baseline (`python3 tools/cmp_disasm.py <baseline> <candidate>`) and verify on a
cold device with the target kernel, fixed CPU pair, single route, and a clean
boot without KernelSU. Treat a failure on an unverified build as unverified,
not as a supported profile.

## 9. Current limitations / ownership notes

- Quest 3S is untested; the maintained target is Quest 3 kernel
  `5.10.240-g55be3759aea4`.
- Dirty Frag asset reuse across all `5.10` builds is by design, but the LKM
  must remain ABI-compatible with the actual kernel build; a different kernel
  tree may still require rebuilding `dirty_frag.ko`.
- UAR offsets are intentionally exact-build only; do not weaken `build_id` /
  `uname_exact` to `kernel_version` without proving the target build parameters.
- `ksud` and `kmi_map.tsv` are universal assets shared by both schemes; the
  per-build `ksu_kmi` file is staged per run from `Build.VERSION.INCREMENTAL`.
  Backend assets are shared per scheme without kernel subdirectories because
  kernel compatibility is enforced by profiles.
