# Native core

LSPrivilege compiles each supported frontend/backend/middleware combination as a `Pipeline<Frontend, Backend, Middleware>`. The resolved PRIV1 v2 profile selects the combination at runtime and carries the backend's kernel configuration dynamically.

## Components

| Component | Available |
| --- | --- |
| Frontend | `direct` |
| Backend | `dirty_frag`, `cve_2026_143466` |
| Middleware route | `dirty_frag`, `cve_2026_143466` |

`dirty_frag` is the CVE-2026-43284 Dirty Frag backend (`session/backend/dirty_frag/`). `cve_2026_143466` is the UAR backend (`session/backend/cve_2026_143466/`). Both run after the terminal `direct` frontend; each backend owns its complete chain and reports success via `StageResult::Done`. Both hand off to the shared multi-CRC `ksud late-load` using the KMI resolved from the system build id (`Build.VERSION.INCREMENTAL` -> staged `ksu_kmi` file, read by bootstrap or the UAR backend); the app stages the shared `ksud` launcher and universal `ksud.real`. UAR runs ksud from its injected root payload.

| File | Responsibility |
| --- | --- |
| [route/component_catalog.hpp](route/component_catalog.hpp) | IDs, availability, supported combinations, and dispatch targets. The single dispatch authority. |
| [route/frontend_contract.hpp](route/frontend_contract.hpp) | Frontend identity and execution contract. |
| [route/backend_contract.hpp](route/backend_contract.hpp), [route/backend_policy.hpp](route/backend_policy.hpp) | Backend identities, registry, and `BackendExecution<B, M>` contract. |
| [route/route_policy.hpp](route/route_policy.hpp) | `MiddlewarePolicy` tags for the two routes and `NoMiddlewarePolicy`. |
| [route/pipeline.hpp](route/pipeline.hpp) | Compile-time checked pipelines and `RunResult` mapping. |
| [route/orchestrator.hpp](route/orchestrator.hpp) | Dispatches each catalogue target to its pipeline. |
| [session/backend/dirty_frag_backend.cpp](session/backend/dirty_frag_backend.cpp) | Loads staged Dirty Frag artifacts/XFRM runtime parameters from the workDir and runs the Dirty Frag engine. |
| [session/backend/cve_2026_143466_backend.cpp](session/backend/cve_2026_143466_backend.cpp) | Runs the UAR engine with the dynamically loaded profile, loads the staged ksud KMI, and forks a keeper on success. |

## Directories

| Directory | Responsibility |
| --- | --- |
| `profile/` | PRIV1 v2 codec, typed model, runtime config headers (`dirty_frag_config.h`, `uar143466_config.h`), and entry points. |
| `route/` | Component contracts, catalogues, policies, pipeline and orchestrator. |
| `session/` | Invocation state, runtime configuration, direct frontend, and backend implementations/engines. |
| `route/` | Component composition only; route implementations live in each backend engine. |
| `platform/`, `support/` | Non-owning POSIX/support helpers. |
| `kernelsnitch/` | Frozen upstream-ported header utilities (not used by the current engines). |
| `tests/` | Host contract, profile transport, and backend config tests. |

The C exploit engines use session-owned state through accessors (`lspriv_*_cfg()`, `lspriv_*_state()`); the only mutable process global is `g_exploit_session`. Kernel addresses, offsets, event IDs, slab geometry, XFRM/retry timing and route tuning come from the PRIV1 route section, not compile-time target constants.

## Build and checks

```sh
python3 build.py userspace
python3 build.py profiles
python3 build.py test --native --dataflow
python3 build.py lint
```

The NDK build produces `build/native/lsprivilege` with zero warnings and zero `clang-tidy` findings. For attack-path changes, compare disassembly against a confirmed baseline and verify on a cold device (see `AGENTS.md`).
