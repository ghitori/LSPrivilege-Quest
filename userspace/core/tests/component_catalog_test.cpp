#include "route/backend_policy.hpp"
#include "route/component_catalog.hpp"
#include "route/frontend_contract.hpp"
#include "route/pipeline.hpp"

#include <cassert>
#include <cstdio>

using namespace lsprivilege;

int32_t main(void) {
    using runtime::BackendKind;
    using runtime::FrontendKind;
    using runtime::MiddlewareKind;

    assert(runtime::frontend_available(FrontendKind::Direct));
    assert(runtime::backend_available(BackendKind::DirtyFrag));
    assert(runtime::backend_available(BackendKind::Cve2026_143466));
    assert(runtime::middleware_available(MiddlewareKind::DirtyFrag));
    assert(runtime::middleware_available(MiddlewareKind::Cve2026_143466));
    assert(!runtime::middleware_available(MiddlewareKind::Auto));

    assert(runtime::selection_supported(
        {FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::DirtyFrag}));
    assert(runtime::selection_supported(
        {FrontendKind::Direct, BackendKind::Cve2026_143466,
         MiddlewareKind::Cve2026_143466}));
    assert(!runtime::selection_supported(
        {FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::Auto}));
    assert(!runtime::selection_supported(
        {FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::Cve2026_143466}));
    assert(!runtime::selection_supported(
        {FrontendKind::Direct, BackendKind::Cve2026_143466, MiddlewareKind::DirtyFrag}));

    const FrontendKind frontends[] = {FrontendKind::Direct};
    const BackendKind backends[] = {BackendKind::DirtyFrag, BackendKind::Cve2026_143466};
    const MiddlewareKind middlewares[] = {
        MiddlewareKind::DirtyFrag, MiddlewareKind::Cve2026_143466, MiddlewareKind::Auto};
    int32_t catalogued = 0;
    for (FrontendKind f : frontends) {
        for (BackendKind b : backends) {
            for (MiddlewareKind m : middlewares) {
                const runtime::ComponentSelection s{f, b, m};
                const bool expected =
                    (b == BackendKind::DirtyFrag && m == MiddlewareKind::DirtyFrag) ||
                    (b == BackendKind::Cve2026_143466 &&
                     m == MiddlewareKind::Cve2026_143466);
                assert(runtime::combination_supported(s) == expected);
                assert(runtime::selection_supported(s) == expected);
                assert((runtime::dispatch_target(s) != runtime::DispatchTarget::None) == expected);
                if (expected) catalogued++;
            }
        }
    }
    assert(catalogued == 2);

    assert(runtime::dispatch_target(
               {FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::DirtyFrag}) ==
           runtime::DispatchTarget::Direct_DirtyFrag);
    assert(runtime::dispatch_target(
               {FrontendKind::Direct, BackendKind::Cve2026_143466,
                MiddlewareKind::Cve2026_143466}) ==
           runtime::DispatchTarget::Direct_Cve2026_143466);
    assert(runtime::dispatch_target(
               {FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::Auto}) ==
           runtime::DispatchTarget::None);

    static_assert(runtime::dispatch_target_of(
                      FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::DirtyFrag) ==
                  runtime::DispatchTarget::Direct_DirtyFrag);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::Direct, BackendKind::Cve2026_143466,
                      MiddlewareKind::Cve2026_143466) ==
                  runtime::DispatchTarget::Direct_Cve2026_143466);
    static_assert(runtime::dispatch_target_of(
                      FrontendKind::Direct, BackendKind::DirtyFrag, MiddlewareKind::Auto) ==
                  runtime::DispatchTarget::None);

    assert(runtime::frontend_name(FrontendKind::Direct) == "direct");
    assert(runtime::backend_name(BackendKind::DirtyFrag) == "dirty_frag");
    assert(runtime::backend_name(BackendKind::Cve2026_143466) == "cve_2026_143466");
    assert(runtime::middleware_name(MiddlewareKind::DirtyFrag) == "dirty_frag");
    assert(runtime::middleware_name(MiddlewareKind::Cve2026_143466) == "cve_2026_143466");
    assert(runtime::middleware_name(MiddlewareKind::Auto) == "auto");

    puts("component_catalog_test: ok");
    return 0;
}
