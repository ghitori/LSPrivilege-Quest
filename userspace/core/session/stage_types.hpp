#ifndef LSPRIVILEGE_STAGE_TYPES_HPP
#define LSPRIVILEGE_STAGE_TYPES_HPP

#include <cstdint>

namespace lsprivilege::session {
    enum class StageResult {
        Failed,
        Continue,
        Done,
        CleanSkip,
        CleanFailure,
    };

    /* Retained as the backend->frontend transfer token; both new exploits
     * complete their own root handoff and the direct frontend is terminal. */
    struct VictimChain {
        int32_t child_alive = 1;
        int32_t seccomp_ok = 0;
        int32_t ever_rooted = 0;
    };
} // namespace lsprivilege::session

#endif
