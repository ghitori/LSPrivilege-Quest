#ifndef LSPRIVILEGE_CVE2026_143466_BACKEND_HPP
#define LSPRIVILEGE_CVE2026_143466_BACKEND_HPP

#include <concepts>

#include "profile/model.h"
#include "route/backend_contract.hpp"
#include "route/component_catalog.hpp"
#include "route/route_policy.hpp"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"

extern "C" int lspriv_uar143466_run(void);

namespace lsprivilege::session::backend {
    struct Cve2026_143466Policy final {
        static constexpr runtime::BackendKind kind =
                runtime::BackendKind::Cve2026_143466;

        template <class Middleware>
            requires std::same_as<Middleware, route::Cve2026_143466Policy>
        [[nodiscard]] static StageResult run(ExploitSession &session,
                                             const profile::kernel_offsets &decoded,
                                             const char *debug_dir, bool force_attack,
                                             VictimChain &chain);
    };

    static_assert(Cve2026_143466Policy::kind ==
                  runtime::backend::Cve2026_143466::kind);
    static_assert(runtime::backend_available(Cve2026_143466Policy::kind));
    static_assert(runtime::BackendIdentity<Cve2026_143466Policy>);
    static_assert(runtime::BackendExecution<Cve2026_143466Policy,
                                            route::Cve2026_143466Policy>);
    static_assert(!runtime::BackendExecution<Cve2026_143466Policy,
                                             route::DirtyFragPolicy>);
} // namespace lsprivilege::session::backend

#endif
