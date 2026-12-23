# Adding a backend or frontend component

LSPrivilege fixes the execution chain at compile time through `Pipeline<Frontend, Backend, Middleware>`.

- **frontend**: startup and handoff. Currently `direct`.
- **backend**: exploit primitive. Currently `dirty_frag` and `cve_2026_143466`.
- **middleware**: compile-time route tag for the selected exploit (`DirtyFragPolicy` / `Cve2026_143466Policy`); the backend owns its chain.

Authorities:

- Availability: `frontend_available` / `backend_available` / `middleware_available` in `route/component_catalog.hpp`.
- Composition and dispatch: `combination_supported`, `dispatch_target_of`, and `dispatch_target` in `route/component_catalog.hpp`; each orchestrator case asserts `P::target`.
- Execution entry: `Pipeline<F,B,M>::run` in `route/pipeline.hpp`.
- Wire/config: PRIV1 v2 sections and HOCON profiles are the only configuration authority. Backend-private values live in `profile/<backend>_config.h`, are declared in `profile/binary.cpp`, and are read dynamically by the C/C++ engine.

## Add a backend

| Area | File | Change |
| --- | --- | --- |
| Profile model | `profile/model.h`, `profile/<backend>_config.h` | Config struct and field in `kernel_offsets`; route enum/catalog if new |
| Wire codec | `profile/binary.cpp` | `route.<token>` field table and backend/route match validation |
| Kotlin wire/codec | `app/profile-core/.../data/route/ExploitRouteConfig.kt`, `NativeProfile.kt` | Field list and route section name |
| Profile schema | `app/profile-core/.../profile/BackendProfileSpec.kt` | Spec, validation, run steps, registry entry |
| Native component | `route/backend_policy.hpp`, `route/backend_contract.hpp`, `route/component_catalog.hpp`, `route/orchestrator.hpp` | Identity, availability, combination, dispatch target and pipeline branch |
| Backend policy/engine | `session/backend/<name>_backend.{hpp,cpp}`, `session/backend/<name>/` | Runtime config validation, artifact/runtime loading, engine entry point |
| Session ownership | `session/exploit_session.hpp` | Engine mutable state lives in `ExploitSession`, accessed through accessors |
| Build | `userspace/Makefile` | C++/C/ASM sources |
| App staging | `data/ExploitArtifactStager.kt` (and XFRM bridge if needed) | Stage bundled artifacts and runtime inputs into workDir |
| Tests | route/component/backend contract, `profile_binary_test`, profile-core tests | Synchronize wire ids/fields and validation |

A route extension section is a flat table of `key -> u64`; presence is key existence. Do not bump the wire version or add environment-variable configuration. Engines must not keep mutable globals: put state in `ExploitSession` and read config through `lspriv_<backend>_cfg()`.

## Add a frontend

Add the `FrontendKind` identity, availability, combinations and dispatch targets, a policy header satisfying `FrontendIdentity`/`FrontendExecution`, and an orchestrator pipeline branch. If a new frontend needs new wire ids, update `profile/binary.h`, `profile/binary.cpp`, and Kotlin `ComponentKind.kt` together.

## Verification gates

```sh
python3 build.py userspace
python3 build.py profiles
python3 build.py test
python3 build.py lint
```

For attack-path changes, compare disassembly with `tools/cmp_disasm.py` against a confirmed baseline and verify on a cold device with a clean boot before marking a component/profile supported.
