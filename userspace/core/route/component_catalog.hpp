#ifndef LSPRIVILEGE_COMPONENT_CATALOG_HPP
#define LSPRIVILEGE_COMPONENT_CATALOG_HPP

#include <cstdint>
#include <string_view>

#include "profile/model.h"

namespace lsprivilege::runtime {
    /* Stable component ids for the two integrated exploit backends. The
     * direct frontend is terminal: both exploits complete their own root
     * handoff inside the backend. */
    enum class FrontendKind : std::uint8_t {
        Direct = 1,
    };

    enum class BackendKind : std::uint8_t {
        DirtyFrag = 1,
        Cve2026_143466 = 2,
    };

    /* The route extension section carries the dynamically loaded kernel
     * configuration for each exploit. */
    using MiddlewareKind = lsprivilege::profile::RouteKind;

    struct ComponentSelection final {
        FrontendKind frontend;
        BackendKind backend;
        MiddlewareKind middleware;
    };

    [[nodiscard]] constexpr bool frontend_available(FrontendKind kind) noexcept {
        return kind == FrontendKind::Direct;
    }

    [[nodiscard]] constexpr bool backend_available(BackendKind kind) noexcept {
        return kind == BackendKind::DirtyFrag ||
               kind == BackendKind::Cve2026_143466;
    }

    [[nodiscard]] constexpr bool middleware_available(MiddlewareKind kind) noexcept {
        return kind == MiddlewareKind::DirtyFrag ||
               kind == MiddlewareKind::Cve2026_143466;
    }

    [[nodiscard]] constexpr bool combination_supported(
        const ComponentSelection &selection) noexcept {
        return selection.frontend == FrontendKind::Direct &&
               ((selection.backend == BackendKind::DirtyFrag &&
                 selection.middleware == MiddlewareKind::DirtyFrag) ||
                (selection.backend == BackendKind::Cve2026_143466 &&
                 selection.middleware == MiddlewareKind::Cve2026_143466));
    }

    [[nodiscard]] constexpr bool selection_supported(
        const ComponentSelection &selection) noexcept {
        return combination_supported(selection);
    }

    enum class DispatchTarget : std::uint8_t {
        None,
        Direct_DirtyFrag,
        Direct_Cve2026_143466,
    };

    [[nodiscard]] constexpr DispatchTarget dispatch_target_of(
        FrontendKind frontend, BackendKind backend,
        MiddlewareKind middleware) noexcept {
        if (frontend != FrontendKind::Direct) return DispatchTarget::None;
        if (backend == BackendKind::DirtyFrag &&
            middleware == MiddlewareKind::DirtyFrag) {
            return DispatchTarget::Direct_DirtyFrag;
        }
        if (backend == BackendKind::Cve2026_143466 &&
            middleware == MiddlewareKind::Cve2026_143466) {
            return DispatchTarget::Direct_Cve2026_143466;
        }
        return DispatchTarget::None;
    }

    [[nodiscard]] constexpr DispatchTarget dispatch_target(
        const ComponentSelection &selection) noexcept {
        if (!combination_supported(selection)) return DispatchTarget::None;
        return dispatch_target_of(selection.frontend, selection.backend,
                                  selection.middleware);
    }

    [[nodiscard]] constexpr std::string_view frontend_name(FrontendKind kind) noexcept {
        return kind == FrontendKind::Direct ? "direct" : "unknown";
    }

    [[nodiscard]] constexpr std::string_view backend_name(BackendKind kind) noexcept {
        switch (kind) {
            case BackendKind::DirtyFrag: return "dirty_frag";
            case BackendKind::Cve2026_143466: return "cve_2026_143466";
        }
        return "unknown";
    }

    [[nodiscard]] constexpr std::string_view middleware_name(MiddlewareKind kind) noexcept {
        switch (kind) {
            case MiddlewareKind::DirtyFrag: return "dirty_frag";
            case MiddlewareKind::Cve2026_143466: return "cve_2026_143466";
            default: return "auto";
        }
    }
} // namespace lsprivilege::runtime

#endif
