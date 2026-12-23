#ifndef LSPRIVILEGE_BACKEND_POLICY_HPP
#define LSPRIVILEGE_BACKEND_POLICY_HPP

#include "route/component_catalog.hpp"

namespace lsprivilege::runtime::backend {
    struct DirtyFrag final {
        static constexpr BackendKind kind = BackendKind::DirtyFrag;
    };

    struct Cve2026_143466 final {
        static constexpr BackendKind kind = BackendKind::Cve2026_143466;
    };

    static_assert(backend_available(DirtyFrag::kind));
    static_assert(backend_available(Cve2026_143466::kind));
} // namespace lsprivilege::runtime::backend

#endif
