#include "route/route_policy.hpp"
#include "session/stage_types.hpp"

#include <cassert>
#include <cstdio>
#include <type_traits>

using namespace lsprivilege;

int32_t main(void) {
    using namespace lsprivilege::route;
    static_assert(DirtyFragPolicy::kind == RouteKind::DirtyFrag);
    static_assert(Cve2026_143466Policy::kind == RouteKind::Cve2026_143466);
    static_assert(NoMiddlewarePolicy::kind == RouteKind::Auto);
    static_assert(MiddlewarePolicy<DirtyFragPolicy>);
    static_assert(MiddlewarePolicy<Cve2026_143466Policy>);
    static_assert(NoMiddleware<NoMiddlewarePolicy>);
    static_assert(!MiddlewarePolicy<NoMiddlewarePolicy>);
    static_assert(!std::is_same_v<DirtyFragPolicy, Cve2026_143466Policy>);
    static_assert(RouteKind::DirtyFrag != RouteKind::Cve2026_143466);

    puts("route_policy_test: ok");
    return 0;
}
