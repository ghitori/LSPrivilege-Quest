#ifndef LSPRIVILEGE_DIRTY_FRAG_BACKEND_HPP
#define LSPRIVILEGE_DIRTY_FRAG_BACKEND_HPP

#include <concepts>

#include "profile/model.h"
#include "route/backend_contract.hpp"
#include "route/component_catalog.hpp"
#include "route/route_policy.hpp"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"

extern "C" int lspriv_dirty_frag_run(void);

namespace lsprivilege::session::backend {
    struct DirtyFragPolicy final {
        static constexpr runtime::BackendKind kind = runtime::BackendKind::DirtyFrag;

        template <class Middleware>
            requires std::same_as<Middleware, route::DirtyFragPolicy>
        [[nodiscard]] static StageResult run(ExploitSession &session,
                                             const profile::kernel_offsets &decoded,
                                             const char *debug_dir, bool force_attack,
                                             VictimChain &chain);
    };

    static_assert(DirtyFragPolicy::kind == runtime::backend::DirtyFrag::kind);
    static_assert(runtime::backend_available(DirtyFragPolicy::kind));
    static_assert(runtime::BackendIdentity<DirtyFragPolicy>);
    static_assert(runtime::BackendExecution<DirtyFragPolicy,
                                            route::DirtyFragPolicy>);
    static_assert(!runtime::BackendExecution<DirtyFragPolicy,
                                             route::Cve2026_143466Policy>);
} // namespace lsprivilege::session::backend

#endif
