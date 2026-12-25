#ifndef LSPRIVILEGE_RUNTIME_PATHS_H
#define LSPRIVILEGE_RUNTIME_PATHS_H

/* Host-safe runtime path normalization shared by RuntimeConfig.
 *
 * Only <string>/<string_view> are used, so the exact legacy truncation and
 * trailing-slash rules can be locked by host fixed-vector tests
 * (tests/runtime_paths_test.cpp). */

#include <cstddef>

#include <string>
#include <string_view>

namespace lsprivilege::config {
    /* Capacities match the historical fixed buffers (content bytes + NUL). */
    inline constexpr size_t kHomeDirCapacity = 256;

    /* Copy at most capacity-1 bytes (the previous snprintf truncation), then drop
 * trailing slashes but never the root slash itself. */
    [[nodiscard]] inline std::string normalize_home_dir(std::string_view home) {
        const size_t limit = kHomeDirCapacity - 1;
        std::string result(
            home.substr(0, home.size() < limit ? home.size() : limit));
        size_t length = result.size();
        while (length > 1 && result[length - 1] == '/') {
            --length;
        }
        result.resize(length);
        return result;
    }

} // namespace lsprivilege::config

#endif
