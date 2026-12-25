#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include "session/runtime_config.h"
#include "session/runtime_paths.h"

#include <cstdlib>

using namespace lsprivilege;

/* Capture process environment paths exactly once. */
int32_t lsprivilege::config::RuntimeConfig::init() {
    std::string home = "/data/local/tmp";
    const char *env_home = getenv("LSPRIVILEGE_HOME");
    if (!env_home || !env_home[0]) env_home = getenv("TMPDIR");
    if (env_home && env_home[0]) home = env_home;
    home_dir = lsprivilege::config::normalize_home_dir(home);
    return 0;
}
