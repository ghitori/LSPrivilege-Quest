#ifndef LSPRIVILEGE_RUNTIME_CONFIG_H
#define LSPRIVILEGE_RUNTIME_CONFIG_H

#include <cstdint>
#include <string>

namespace lsprivilege::config {
    /* Runtime environment snapshot captured once from the environment. */
    class RuntimeConfig final {
    public:
        std::string home_dir = "/data/local/tmp";

        RuntimeConfig() noexcept = default;

        /* Capture the process environment exactly once. */
        int32_t init();
    };
} // namespace lsprivilege::config

#endif
