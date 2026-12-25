/* Host test for the new backend dataflow: session-owned dynamic config is
 * read from the decoded profile and route selection maps to the direct path. */

#include "profile/model.h"
#include "route/component_catalog.hpp"
#include "route/orchestrator.hpp"
#include "session/backend/cve_2026_143466/engine_params.h"
#include "session/backend/dirty_frag/engine_params.h"
#include "session/exploit_session.hpp"
#include "session/root_preflight.hpp"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace lsprivilege;

int32_t main(void) {
    profile::kernel_offsets decoded{};
    decoded.uname_r = "5.10.240-g55be3759aea4";
    decoded.route = profile::kRouteDirtyFrag;
    decoded.dirty_frag.vendor_target_index = 2;
    decoded.dirty_frag.hook_target_index = 1;
    decoded.dirty_frag.patch_retry_limit = 7;
    decoded.dirty_frag.patch_retry_delay_us = 1234;
    decoded.dirty_frag.marker_timeout_ms = 5000;
    decoded.dirty_frag.trigger_delay_us = 250000;
    decoded.uar143466.sock_rfree_jt = 0xffffffc00943fd88ULL;
    decoded.uar143466.selinux_state = 0xffffffc00a942198ULL;
    decoded.uar143466.uds_order = 3;
    decoded.uar143466.event_mm_page_alloc = 221;

    assert(!session::should_skip_rooted_attack(true));

    auto &session = session::g_exploit_session;
    session.active_offsets = &decoded;
    assert(lspriv_dirty_frag_cfg()->vendor_target_index == 2);
    assert(DF_CFG(patch_retry_limit) == 7);
    assert(KP_SELINUX_STATE == 0xffffffc00a942198ULL);
    assert(KP_UDS_ORDER == 3);
    assert(KP_EVENT_MM_PAGE_ALLOC == 221);

    const runtime::ComponentSelection direct_dirty_frag{
        runtime::FrontendKind::Direct, runtime::BackendKind::DirtyFrag,
        runtime::MiddlewareKind::DirtyFrag};
    assert(runtime::selection_supported(direct_dirty_frag));
    const runtime::ComponentSelection direct_uar{
        runtime::FrontendKind::Direct, runtime::BackendKind::Cve2026_143466,
        runtime::MiddlewareKind::Cve2026_143466};
    assert(runtime::selection_supported(direct_uar));
    assert(!runtime::selection_supported(
        {runtime::FrontendKind::Direct, runtime::BackendKind::DirtyFrag,
         runtime::MiddlewareKind::Cve2026_143466}));

    puts("backend_dataflow_test: ok");
    return 0;
}
