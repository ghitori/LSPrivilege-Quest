#ifndef LSPRIVILEGE_PIPELINE_HPP
#define LSPRIVILEGE_PIPELINE_HPP

#include "route/backend_contract.hpp"
#include "route/component_catalog.hpp"
#include "route/frontend_contract.hpp"
#include "route/route_policy.hpp"
#include "session/exploit_session.hpp"
#include "session/stage_types.hpp"

#include <optional>

namespace lsprivilege::runtime {
    enum class RunCode {
        Completed,
        DiagnosticStop,
        CleanSkip,
        CleanFailure,
        Failed,
        Rejected,
    };

    enum class RunStage {
        None,
        Backend,
        Frontend,
    };

    struct RunResult final {
        RunCode code = RunCode::Failed;
        RunStage stage = RunStage::None;
    };

    template <class Frontend, class Backend, class Middleware>
    [[nodiscard]] constexpr bool pipeline_catalogued() noexcept {
        return combination_supported(
            ComponentSelection{Frontend::kind, Backend::kind, Middleware::kind});
    }

    [[nodiscard]] constexpr std::optional<RunResult> pipeline_backend_result(
            session::StageResult result) noexcept {
        switch (result) {
            case session::StageResult::Failed:
                return RunResult{.code = RunCode::Failed, .stage = RunStage::Backend};
            case session::StageResult::Done:
                return RunResult{.code = RunCode::DiagnosticStop, .stage = RunStage::Backend};
            case session::StageResult::CleanSkip:
                return RunResult{.code = RunCode::CleanSkip, .stage = RunStage::Backend};
            case session::StageResult::CleanFailure:
                return RunResult{.code = RunCode::CleanFailure, .stage = RunStage::Backend};
            case session::StageResult::Continue:
                return std::nullopt;
        }
        return RunResult{.code = RunCode::Failed, .stage = RunStage::Backend};
    }

    [[nodiscard]] constexpr RunResult pipeline_frontend_result(
            session::StageResult result) noexcept {
        switch (result) {
            case session::StageResult::Done:
                return RunResult{.code = RunCode::Completed, .stage = RunStage::Frontend};
            case session::StageResult::Failed:
            case session::StageResult::Continue:
            case session::StageResult::CleanSkip:
            case session::StageResult::CleanFailure:
                return RunResult{.code = RunCode::Failed, .stage = RunStage::Frontend};
        }
        return RunResult{.code = RunCode::Failed, .stage = RunStage::Frontend};
    }

    template <class Frontend, class Backend, class Middleware>
    struct Pipeline final {
        static constexpr FrontendKind frontend = Frontend::kind;
        static constexpr BackendKind backend = Backend::kind;
        static constexpr MiddlewareKind middleware = Middleware::kind;
        static constexpr bool catalogued = pipeline_catalogued<Frontend, Backend, Middleware>();
        static_assert(catalogued, "pipeline must be a catalogued combination");
        static_assert(route::MiddlewarePolicy<Middleware> ||
                          route::NoMiddleware<Middleware>,
                      "middleware must be a route policy or NoMiddlewarePolicy");
        static_assert(FrontendExecution<Frontend>,
                      "frontend must satisfy the terminal execution contract");
        static_assert(BackendExecution<Backend, Middleware>,
                      "backend must satisfy the execution contract for this middleware");

        static constexpr DispatchTarget target =
                dispatch_target_of(Frontend::kind, Backend::kind, Middleware::kind);
        static_assert(target != DispatchTarget::None);

        [[nodiscard]] static RunResult run(session::ExploitSession &exploit_session,
                                           const profile::kernel_offsets &decoded,
                                           const char *debug_dir, bool force_attack) {
            session::VictimChain chain{};
            const std::optional<RunResult> backend_result = pipeline_backend_result(
                Backend::template run<Middleware>(exploit_session, decoded, debug_dir,
                                                  force_attack, chain));
            if (backend_result.has_value()) return *backend_result;
            return pipeline_frontend_result(Frontend::run(exploit_session, chain));
        }
    };
} // namespace lsprivilege::runtime

#endif
