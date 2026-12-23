#include "route/backend_contract.hpp"
#include "route/pipeline.hpp"
#include "route/route_policy.hpp"
#include "session/backend/cve_2026_143466_backend.hpp"
#include "session/backend/dirty_frag_backend.hpp"
#include "session/direct_frontend.hpp"

#include <cassert>
#include <cstdio>

using namespace lsprivilege;

int32_t main(void) {
    using runtime::BackendExecution;
    using runtime::BackendIdentity;

    static_assert(BackendIdentity<runtime::backend::DirtyFrag>);
    static_assert(BackendIdentity<runtime::backend::Cve2026_143466>);
    static_assert(BackendIdentity<session::backend::DirtyFragPolicy>);
    static_assert(BackendIdentity<session::backend::Cve2026_143466Policy>);

    static_assert(BackendExecution<session::backend::DirtyFragPolicy, route::DirtyFragPolicy>);
    static_assert(BackendExecution<session::backend::Cve2026_143466Policy,
                                   route::Cve2026_143466Policy>);
    static_assert(!BackendExecution<session::backend::DirtyFragPolicy,
                                    route::Cve2026_143466Policy>);
    static_assert(!BackendExecution<session::backend::Cve2026_143466Policy,
                                    route::DirtyFragPolicy>);
    static_assert(!BackendExecution<session::backend::DirtyFragPolicy,
                                    route::NoMiddlewarePolicy>);

    static_assert(route::NoMiddlewarePolicy::kind == profile::RouteKind::Auto);
    static_assert(route::NoMiddleware<route::NoMiddlewarePolicy>);
    static_assert(!route::MiddlewarePolicy<route::NoMiddlewarePolicy>);
    static_assert(!runtime::middleware_available(route::NoMiddlewarePolicy::kind));

    static_assert(session::backend::DirtyFragPolicy::kind == runtime::backend::DirtyFrag::kind);
    static_assert(session::backend::Cve2026_143466Policy::kind ==
                  runtime::backend::Cve2026_143466::kind);
    static_assert(session::frontend::DirectPolicy::kind == runtime::FrontendKind::Direct);

    using DirtyFragPipeline = runtime::Pipeline<session::frontend::DirectPolicy,
                                             session::backend::DirtyFragPolicy,
                                             route::DirtyFragPolicy>;
    using UarPipeline = runtime::Pipeline<session::frontend::DirectPolicy,
                                          session::backend::Cve2026_143466Policy,
                                          route::Cve2026_143466Policy>;
    static_assert(DirtyFragPipeline::catalogued && UarPipeline::catalogued);
    static_assert(DirtyFragPipeline::target == runtime::DispatchTarget::Direct_DirtyFrag);
    static_assert(UarPipeline::target == runtime::DispatchTarget::Direct_Cve2026_143466);
    static_assert(!runtime::pipeline_catalogued<session::frontend::DirectPolicy,
                                                session::backend::DirtyFragPolicy,
                                                route::Cve2026_143466Policy>());
    static_assert(!runtime::pipeline_catalogued<session::frontend::DirectPolicy,
                                                session::backend::DirtyFragPolicy,
                                                route::NoMiddlewarePolicy>());

    static_assert(runtime::FrontendIdentity<session::frontend::DirectPolicy>);
    static_assert(runtime::FrontendExecution<session::frontend::DirectPolicy>);

    using session::StageResult;
    using runtime::RunCode;
    using runtime::RunStage;
    constexpr auto backend = runtime::pipeline_backend_result;
    constexpr auto frontend = runtime::pipeline_frontend_result;
    static_assert(backend(StageResult::Failed)->code == RunCode::Failed);
    static_assert(backend(StageResult::Done)->code == RunCode::DiagnosticStop);
    static_assert(!backend(StageResult::Continue).has_value());
    static_assert(backend(StageResult::CleanSkip)->code == RunCode::CleanSkip);
    static_assert(backend(StageResult::CleanFailure)->code == RunCode::CleanFailure);
    static_assert(frontend(StageResult::Done).code == RunCode::Completed);
    for (const StageResult result :
         {StageResult::Failed, StageResult::Continue, StageResult::CleanSkip,
          StageResult::CleanFailure}) {
        const runtime::RunResult mapped = frontend(result);
        assert(mapped.code == RunCode::Failed);
        assert(mapped.stage == RunStage::Frontend);
    }

    int32_t known = 0;
    runtime::for_each_backend([&]<class B>() {
        known++;
        assert(runtime::backend_name(B::kind) != "");
    });
    assert(known == 2);
    int32_t frontends = 0;
    runtime::for_each_frontend([&]<class F>() {
        frontends++;
        assert(runtime::frontend_name(F::kind) != "");
    });
    assert(frontends == 1);
    assert(runtime::backend_available(runtime::backend::DirtyFrag::kind));
    assert(runtime::backend_available(runtime::backend::Cve2026_143466::kind));

    puts("backend_contract_test: ok");
    return 0;
}
