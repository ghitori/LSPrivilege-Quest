#include "profile/binary.h"

#include <cassert>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>

using namespace lsprivilege;

namespace {
    void put_u16(std::string &out, uint16_t value) {
        out.push_back(static_cast<char>(value & 0xff));
        out.push_back(static_cast<char>((value >> 8) & 0xff));
    }
    void put_u32(std::string &out, uint32_t value) {
        for (int i = 0; i < 4; i++) out.push_back(static_cast<char>((value >> (8 * i)) & 0xff));
    }
    void put_u64(std::string &out, uint64_t value) {
        for (int i = 0; i < 8; i++) out.push_back(static_cast<char>((value >> (8 * i)) & 0xff));
    }
    std::string build_doc(uint16_t frontend, uint16_t backend, uint8_t route,
                          const std::string &release,
                          const std::string &route_section_name,
                          uint64_t route_value) {
        std::string out;
        put_u32(out, binary_profile::kMagic);
        put_u16(out, binary_profile::kVersion);
        put_u16(out, frontend);
        put_u16(out, backend);
        put_u16(out, route);
        put_u16(out, static_cast<uint16_t>(release.size()));
        put_u16(out, 0);
        out += release;
        put_u16(out, 2);
        for (const std::string &name : {std::string("meta"), route_section_name}) {
            out.push_back(static_cast<char>(name.size()));
            out += name;
            put_u32(out, 1);
            const std::string key = name == "meta" ? "kernel_major" :
                (route_section_name == "route.dirty_frag" ? "trigger_delay_us":
                                                         "selinux_state");
            out.push_back(static_cast<char>(key.size()));
            out += key;
            put_u64(out, name == "meta" ? 5u : route_value);
        }
        return out;
    }
}

int32_t main(void) {
    char release[64] = {0};
    profile::kernel_offsets parsed{};
    profile::kernel_offsets values{};
    values.uname_r = "5.10.240-g55be3759aea4";
    values.route = profile::kRouteDirtyFrag;
    values.meta.kernel_major = 5;
    values.dirty_frag.vendor_target_index = 0;
    values.dirty_frag.hook_target_index = 1;
    values.dirty_frag.patch_retry_limit = 8;
    values.dirty_frag.patch_retry_delay_us = 1000;
    values.dirty_frag.marker_timeout_ms = 10000;
    values.dirty_frag.trigger_delay_us = 500000;
    char buffer[8192];
    const int32_t size = binary_profile::serialize(&values, buffer, sizeof(buffer));
    assert(size > 0);
    binary_profile::component_ids ids{};
    assert(binary_profile::parse(std::string_view(buffer, static_cast<size_t>(size)), &parsed,
                                 release, sizeof(release), &ids) == 0);
    assert(ids.frontend == binary_profile::kFrontendDirect);
    assert(ids.backend == binary_profile::kBackendDirtyFrag);
    assert(ids.middleware == profile::kRouteDirtyFrag);
    assert(strcmp(release, values.uname_r) == 0);
    assert(parsed.route == profile::kRouteDirtyFrag);
    assert(parsed.dirty_frag.vendor_target_index == 0);
    assert(parsed.dirty_frag.hook_target_index == 1);
    assert(parsed.dirty_frag.patch_retry_limit == 8);
    assert(parsed.dirty_frag.patch_retry_delay_us == 1000);
    assert(parsed.dirty_frag.marker_timeout_ms == 10000);
    assert(parsed.dirty_frag.trigger_delay_us == 500000);

    profile::kernel_offsets uar{};
    uar.uname_r = values.uname_r;
    uar.route = profile::kRouteCve2026_143466;
    uar.meta.kernel_major = 5;
    uar.uar143466.sock_rfree_jt = 0xffffffc00943fd88ULL;
    uar.uar143466.selinux_state = 0xffffffc00a942198ULL;
    uar.uar143466.event_inet_sock_set_state = 806;
    uar.uar143466.uds_order = 3;
    const int32_t usize = binary_profile::serialize(&uar, buffer, sizeof(buffer));
    assert(usize > 0);
    assert(binary_profile::parse(std::string_view(buffer, static_cast<size_t>(usize)), &parsed,
                                 release, sizeof(release), &ids) == 0);
    assert(ids.backend == binary_profile::kBackendCve2026143466);
    assert(ids.middleware == profile::kRouteCve2026_143466);
    assert(parsed.uar143466.sock_rfree_jt == 0xffffffc00943fd88ULL);
    assert(parsed.uar143466.selinux_state == 0xffffffc00a942198ULL);
    assert(parsed.uar143466.event_inet_sock_set_state == 806);
    assert(parsed.uar143466.uds_order == 3);
    assert(parsed.uar143466.sock_wfree_jt == 0);

    /* Backend/route mismatch is rejected. */
    const std::string mismatch = build_doc(binary_profile::kFrontendDirect,
        binary_profile::kBackendDirtyFrag, profile::kRouteCve2026_143466,
        "bad", "route.cve_2026_143466", 123);
    assert(binary_profile::parse(mismatch, &parsed, release, sizeof(release), &ids) != 0);
    /* Missing route is rejected. */
    const std::string no_route = build_doc(binary_profile::kFrontendDirect,
        binary_profile::kBackendDirtyFrag, profile::kRouteAuto, "bad", "route.dirty_frag", 123);
    assert(binary_profile::parse(no_route, &parsed, release, sizeof(release), &ids) != 0);
    /* Unknown component is rejected. */
    const std::string unknown = build_doc(7, binary_profile::kBackendDirtyFrag,
        profile::kRouteDirtyFrag, "bad", "route.dirty_frag", 123);
    assert(binary_profile::parse(unknown, &parsed, release, sizeof(release), &ids) != 0);
    /* Foreign route sections are ignored rather than merged. */
    const std::string foreign = build_doc(binary_profile::kFrontendDirect,
        binary_profile::kBackendDirtyFrag, profile::kRouteDirtyFrag, "ok",
        "route.cve_2026_143466", 999);
    assert(binary_profile::parse(foreign, &parsed, release, sizeof(release), &ids) == 0);
    assert(parsed.uar143466.selinux_state == 0);
    assert(parsed.dirty_frag.trigger_delay_us == 0);

    puts("profile_binary_test: ok");
    return 0;
}
