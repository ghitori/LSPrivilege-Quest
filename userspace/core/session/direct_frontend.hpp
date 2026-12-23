#ifndef LSPRIVILEGE_DIRECT_FRONTEND_HPP
#define LSPRIVILEGE_DIRECT_FRONTEND_HPP

#include "route/component_catalog.hpp"
#include "route/frontend_contract.hpp"
#include "session/stage_types.hpp"

namespace lsprivilege::session {
    struct ExploitSession;
}

namespace lsprivilege::session::frontend {
    struct DirectPolicy final {
        static constexpr runtime::FrontendKind kind = runtime::FrontendKind::Direct;

        [[nodiscard]] static StageResult run(ExploitSession &, const VictimChain &) {
            return StageResult::Done;
        }
    };

    static_assert(runtime::FrontendIdentity<DirectPolicy>);
    static_assert(runtime::FrontendExecution<DirectPolicy>);
} // namespace lsprivilege::session::frontend

#endif
