#include "../session/exploit_session.hpp"
#include "../profile/model.h"

#include <cassert>
#include <cstddef>
#include <cstdio>
#include <type_traits>

using namespace lsprivilege;

int32_t main(void) {
    static_assert(std::is_standard_layout_v<session::ExploitSession>);
    static_assert(sizeof(session::ExploitSession{}.uar143466_state) >
                  sizeof(lspriv_uar143466_config));
    static_assert(sizeof(session::ExploitSession{}.dirty_frag_state) >=
                  sizeof(lspriv_dirty_frag_config));
    assert(session::g_exploit_session.active_offsets == nullptr);
    assert(session::g_exploit_session.uar143466_state.g_pl == nullptr);
    assert(session::g_exploit_session.dirty_frag_state.ko_data == nullptr);
    puts("session_layout_test: ok");
    return 0;
}
