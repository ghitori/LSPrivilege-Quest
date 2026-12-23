#include "profile/model.h"

#include <cassert>
#include <cstdio>
#include <cstring>

using namespace lsprivilege;

int32_t main(void) {
    profile::kernel_offsets decoded = {};
    decoded.uname_r = "5.10.240-g55be3759aea4";
    decoded.route = profile::kRouteDirtyFrag;
    decoded.meta.kernel_major = 5;
    decoded.dirty_frag.vendor_target_index = 0;
    decoded.dirty_frag.hook_target_index = 1;
    decoded.dirty_frag.patch_retry_limit = 8;
    decoded.dirty_frag.patch_retry_delay_us = 1000;
    decoded.dirty_frag.marker_timeout_ms = 10000;
    decoded.dirty_frag.trigger_delay_us = 500000;
    decoded.uar143466.sock_rfree_jt = 0xffffffc00943fd88ULL;
    decoded.uar143466.sock_wfree_jt = 0xffffffc00943fda8ULL;
    decoded.uar143466.selinux_state = 0xffffffc00a942198ULL;
    decoded.uar143466.event_inet_sock_set_state = 806;
    decoded.uar143466.uds_order = 3;

    profile::TargetProfile profile = profile::TargetProfile::from(&decoded);
    decoded.dirty_frag.vendor_target_index = 5;
    decoded.uar143466.selinux_state = 0;
    assert(profile.loaded());
    assert(profile.supports(profile::RouteKind::DirtyFrag));
    assert(!profile.supports(profile::RouteKind::Cve2026_143466));
    assert(profile.values() != nullptr);
    assert(profile.values()->dirty_frag.vendor_target_index == 0);
    assert(profile.values()->dirty_frag.hook_target_index == 1);
    assert(profile.values()->dirty_frag.trigger_delay_us == 500000);
    assert(profile.values()->uar143466.selinux_state == 0xffffffc00a942198ULL);
    assert(profile.values()->uar143466.event_inet_sock_set_state == 806);

    profile::kernel_offsets uar = {};
    uar.route = profile::kRouteCve2026_143466;
    profile::TargetProfile p2 = profile::TargetProfile::from(&uar);
    assert(p2.supports(profile::RouteKind::Cve2026_143466));
    assert(!p2.supports(profile::RouteKind::DirtyFrag));

    profile::TargetProfile empty{};
    assert(!empty.loaded());
    assert(empty.route() == profile::RouteKind::Auto);
    assert(!empty.supports(profile::RouteKind::DirtyFrag));
    assert(empty.values() == nullptr);

    puts("profile_test: ok");
    return 0;
}
