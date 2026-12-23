#ifndef LSPRIVILEGE_ROUTE_POLICY_HPP
#define LSPRIVILEGE_ROUTE_POLICY_HPP

#include <concepts>
#include <type_traits>

#include "profile/model.h"
#include "session/stage_types.hpp"

namespace lsprivilege::session {
    struct ExploitSession;
}

namespace lsprivilege::route {
    using RouteKind = lsprivilege::profile::RouteKind;

    struct RoutePolicyDefaults {
        static bool w2_fast_repair_prebuild(session::ExploitSession &) noexcept {
            return true;
        }

        static bool w2_fast_repair_activate(session::ExploitSession &) noexcept {
            return true;
        }
    };

    /* Route tags for the two exploit chains. The backend owns the whole chain;
     * these tags preserve the compile-time Pipeline<Frontend, Backend,
     * Middleware> composition boundary and carry the selected route id. */
    struct DirtyFragPolicy final : RoutePolicyDefaults {
        static constexpr RouteKind kind = RouteKind::DirtyFrag;
    };

    struct Cve2026_143466Policy final : RoutePolicyDefaults {
        static constexpr RouteKind kind = RouteKind::Cve2026_143466;
    };

    struct NoMiddlewarePolicy final {
        static constexpr RouteKind kind = RouteKind::Auto;
    };

    template <class P>
    concept MiddlewarePolicy = requires {
        { P::kind } -> std::convertible_to<RouteKind>;
    } && !std::same_as<P, NoMiddlewarePolicy>;

    template <class P>
    concept NoMiddleware = std::same_as<P, NoMiddlewarePolicy>;

    static_assert(MiddlewarePolicy<DirtyFragPolicy>);
    static_assert(MiddlewarePolicy<Cve2026_143466Policy>);
    static_assert(NoMiddlewarePolicy::kind == RouteKind::Auto);
    static_assert(!MiddlewarePolicy<NoMiddlewarePolicy>);
} // namespace lsprivilege::route

#endif
