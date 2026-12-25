#ifndef LSPRIVILEGE_SESSION_ROOT_PREFLIGHT_HPP
#define LSPRIVILEGE_SESSION_ROOT_PREFLIGHT_HPP

#include <string_view>

namespace lsprivilege::session {
    /* Skip the attack when root is already owned in the current boot. */
    [[nodiscard]] bool should_skip_rooted_attack(
        bool force_attack, std::string_view home_dir = {}) noexcept;
} // namespace lsprivilege::session

#endif
