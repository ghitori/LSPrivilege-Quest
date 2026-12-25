/* Host fixed-vector test for runtime path normalization. Locks the legacy
 * snprintf truncation and trailing-slash rules used by RuntimeConfig. */

#include "../session/runtime_paths.h"

#include <cassert>
#include <cstdint>
#include <cstdio>

#include <string>

using namespace lsprivilege;

int32_t main(void) {
    assert(config::normalize_home_dir("/data/local/tmp") == "/data/local/tmp");
    assert(config::normalize_home_dir("/data/local/tmp/") == "/data/local/tmp");
    assert(config::normalize_home_dir("/data//tmp///") == "/data//tmp");
    assert(config::normalize_home_dir("/") == "/");
    assert(config::normalize_home_dir("") == "");
    assert(config::normalize_home_dir("///") == "/");

    const std::string long_home(config::kHomeDirCapacity + 200, 'a');
    const std::string normalized = config::normalize_home_dir(long_home);
    assert(normalized.size() == config::kHomeDirCapacity - 1);

    puts("runtime_paths_test: ok");
    return 0;
}
