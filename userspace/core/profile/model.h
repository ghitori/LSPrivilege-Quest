#ifndef LSPRIVILEGE_PROFILE_H
#define LSPRIVILEGE_PROFILE_H

#include <cstddef>
#include <cstdint>

#include <array>
#include <cstring>
#include <string_view>
#include <utility>

#include "profile/dirty_frag_config.h"
#include "profile/uar143466_config.h"

namespace lsprivilege::profile {
    /* Explicit route selection written by the profile ("route": "<name>").
     * Each supported exploit owns one route extension section carrying its
     * dynamically loaded kernel configuration. */
    enum class RouteKind : uint8_t {
        Auto = 0,
        DirtyFrag = 1,
        Cve2026_143466 = 2,
    };

    /* Wire values for the v2 binary transport. */
    inline constexpr uint8_t kRouteAuto = std::to_underlying(RouteKind::Auto);
    inline constexpr uint8_t kRouteDirtyFrag = std::to_underlying(RouteKind::DirtyFrag);
    inline constexpr uint8_t kRouteCve2026_143466 =
            std::to_underlying(RouteKind::Cve2026_143466);

    /* Single native route catalog: token <-> wire value. */
    struct RouteCatalogEntry {
        std::string_view token;
        uint8_t wire;
    };

    inline constexpr RouteCatalogEntry kRouteCatalog[] = {
        {"dirty_frag", kRouteDirtyFrag},
        {"cve_2026_143466", kRouteCve2026_143466},
    };

    [[nodiscard]] inline uint8_t route_kind_from_string(std::string_view name) {
        for (const RouteCatalogEntry &entry : kRouteCatalog) {
            if (name == entry.token) return entry.wire;
        }
        return kRouteAuto;
    }

    /* Wire v2 model objects, one per transport section. Signedness/width mirror
     * Kotlin (uint8_t->UByte, uint32_t->UInt, uint64_t->ULong, int32_t->Int).
     * Fields with a runtime fallback are std::optional: absence means "not
     * provided", distinct from a provided 0. */
    struct ProfileMeta {
        uint8_t kernel_major = 0;
        uint8_t recommend_shizuku = 0;
        uint8_t fallback_route = 0;
        uint8_t safe_mode = 0;
        uint8_t soft_reboot = 0;
    };

    /* Native transport representation of one Kotlin-resolved profile. */
    struct kernel_offsets {
        const char *uname_r;
        uint8_t route;
        ProfileMeta meta;
        /* Runtime-loaded kernel/device config for the two supported exploits. */
        lspriv_dirty_frag_config dirty_frag = {};
        lspriv_uar143466_config uar143466 = {};

        /* Typed view of the wire route field so callers need no cast. */
        [[nodiscard]] RouteKind route_kind() const noexcept {
            return static_cast<RouteKind>(route);
        }
    };

    /* Immutable runtime snapshot copied from the transport representation.
     * The C++ value owns uname_r and rebinds the transport pointer after every
     * copy/move. The C layout remains available as a compatibility façade. */
    class TargetProfile final {
    public:
        TargetProfile() noexcept = default;

        explicit TargetProfile(const struct kernel_offsets &transport) noexcept
            : values_(transport), loaded_(true) {
            copy_release(transport.uname_r);
        }

        TargetProfile(const TargetProfile &other) noexcept
            : values_(other.values_), release_(other.release_),
              loaded_(other.loaded_) {
            rebind_release();
        }

        TargetProfile &operator=(const TargetProfile &other) noexcept {
            if (this != &other) {
                values_ = other.values_;
                release_ = other.release_;
                loaded_ = other.loaded_;
                rebind_release();
            }
            return *this;
        }

        /* Delegates to the copy constructor on purpose: rebinds the release buffer
         * and keeps the moved-from profile valid for the process-wide accessor. */
        TargetProfile(TargetProfile &&other) noexcept
            : TargetProfile(other) { // NOLINT(performance-move-constructor-init)
        }

        TargetProfile &operator=(TargetProfile &&other) noexcept {
            return *this = other;
        }

        [[nodiscard]] const struct kernel_offsets *values() const noexcept {
            return loaded_ ? &values_ : nullptr;
        }

        [[nodiscard]] bool loaded() const noexcept { return loaded_; }

        [[nodiscard]] RouteKind route() const noexcept {
            return loaded_ ? static_cast<RouteKind>(values_.route) : RouteKind::Auto;
        }

        [[nodiscard]] bool supports(RouteKind kind) const noexcept {
            return route() == kind;
        }

        static TargetProfile from(const struct kernel_offsets *values) {
            return values ? TargetProfile(*values) : TargetProfile();
        }

    private:
        void copy_release(const char *release) noexcept {
            release_.fill('\0');
            if (release) {
                const size_t length = std::strlen(release);
                const size_t copied =
                        length < release_.size() ? length : release_.size() - 1;
                std::memcpy(release_.data(), release, copied);
            }
            rebind_release();
        }

        void rebind_release() noexcept {
            values_.uname_r = loaded_ ? release_.data() : nullptr;
        }

        struct kernel_offsets values_{};
        std::array<char, 256> release_{};
        bool loaded_ = false;
    };
} // namespace lsprivilege::profile

#endif
