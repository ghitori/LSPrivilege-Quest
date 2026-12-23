package org.lsposed.lsprivilege.data.profile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.lsposed.lsprivilege.data.HoconSupport
import org.lsposed.lsprivilege.data.NativeProfileDocument
import org.lsposed.lsprivilege.data.ValueMap
import org.lsposed.lsprivilege.data.asValueMap
import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.component.FrontendKind
import org.lsposed.lsprivilege.data.route.DirtyFragRouteFields
import org.lsposed.lsprivilege.data.route.RouteKind
import org.lsposed.lsprivilege.data.route.Uar143466RouteFields

class NewBackendProfileTest {
    private fun dirty_fragMap(): ValueMap = HoconSupport.parseValue(
        """
        schema_version = 2
        id = "dirty_frag-test"
        title = "Dirty Frag"
        pipeline {
          frontend = "direct"
          backend = "dirty_frag"
        }
        match {
          uname_exact = "5.10.240-test"
        }
        strategy {
          tier = "exact_verified"
          priority = 110
          auto_probe = true
          stop_chain_on_dirty = true
          recommend_shizuku = false
        }
        route {
          dirty_frag {
            vendor_target_index = 0
            hook_target_index = 0
            patch_retry_limit = 8
            patch_retry_delay_us = 1000
            marker_timeout_ms = 10000
            trigger_delay_us = 500000
            soft_reboot = 0
            disable_modules = 0
          }
        }
        """.trimIndent(),
    ).asValueMap()!!

    private fun uarMap(): ValueMap {
        val fields = Uar143466RouteFields.keys.joinToString("\n") { key ->
            val value = when (key) {
                "sock_rfree_jt" -> "0xffffffc00943fd88"
                "sock_wfree_jt" -> "0xffffffc00943fda8"
                "selinux_state" -> "0xffffffc00a942198"
                "init_task" -> "0xffffffc00a7ec200"
                "prepare_creds" -> "0xffffffc00820b13c"
                "kaslr_max_slide" -> "0x3000000000"
                "direct_map_base", "page_offset" -> "0xffffff8000000000"
                "uds_gfp" -> "0x5428c0"
                "uds_order" -> "3"
                "base_mask" -> "0x7fff"
                else -> "1"
            }
            "    $key = $value"
        }
        return HoconSupport.parseValue(
            """
            schema_version = 2
            id = "uar-test"
            title = "UAR"
            pipeline {
              frontend = "direct"
              backend = "cve_2026_143466"
            }
            match {
              uname_exact = "5.10.240-test"
              build_id = "52345320035400520"
            }
            strategy {
              tier = "exact_verified"
              priority = 100
              auto_probe = true
              stop_chain_on_dirty = true
              recommend_shizuku = true
            }
            route {
              cve_2026_143466 {
            $fields
              }
            }
            """.trimIndent(),
        ).asValueMap()!!
    }

    @Test
    fun `dirty_frag profile validates and serializes route section`() {
        val map = dirty_fragMap()
        val descriptor = SchemaNormalizer.parse(map, StrategySource.BUILTIN_GENERIC, "dirty_frag-test.conf")
        assertNotNull(descriptor)
        assertEquals(FrontendKind.Direct, descriptor!!.frontend)
        assertEquals(BackendKind.DirtyFrag, descriptor.backend)
        assertEquals(RouteKind.DIRTY_FRAG, descriptor.route)
        val errors = ProfileResolver.validateMerged(map, "dirty_frag", null)
        assertTrue(errors.toString(), errors.isEmpty())
        val bytes = NativeProfileDocument.fromStrategy(
            descriptor, "5.10.240-test", map,
        ) { path -> ProfileResolver.nativeValue(map, "dirty_frag", null, path) }.toBinary()
        val decoded = NativeProfileDocument.fromBinary(bytes)
        assertNotNull(decoded)
        assertEquals(BackendKind.DirtyFrag, BackendKind.fromWire(decoded!!.backendKind.toInt()))
        assertEquals(RouteKind.DIRTY_FRAG, RouteKind.fromWire(decoded.routeKind))
        assertEquals(8, decoded.routeConfig.entries().first { it.first == "patch_retry_limit" }.second.toInt())
    }

    @Test
    fun `uar profile accepts hex values and rejects missing or zero fields`() {
        val map = uarMap()
        val errors = ProfileResolver.validateMerged(map, "cve_2026_143466", null)
        assertTrue(errors.toString(), errors.isEmpty())
        val descriptor = SchemaNormalizer.parse(map, StrategySource.BUILTIN_GENERIC, "uar-test.conf")!!
        assertEquals(BackendKind.Cve2026_143466, descriptor.backend)
        assertEquals("52345320035400520", descriptor.match.buildId)
        val matched = descriptor.match.evaluate(
            DeviceFacts(unameRelease = "5.10.240-test", buildId = "52345320035400520"),
        )
        assertTrue(matched is MatchOutcome.Matched)
        val wrongBuild = descriptor.match.evaluate(
            DeviceFacts(unameRelease = "5.10.240-test", buildId = "52083180010100520"),
        )
        assertTrue(wrongBuild is MatchOutcome.Rejected)
        val unknownBuild = descriptor.match.evaluate(
            DeviceFacts(unameRelease = "5.10.240-test"),
        )
        assertTrue(unknownBuild is MatchOutcome.Rejected)
        val bytes = NativeProfileDocument.fromStrategy(
            descriptor, "5.10.240-test", map,
        ) { path -> ProfileResolver.nativeValue(map, "cve_2026_143466", null, path) }.toBinary()
        val decoded = NativeProfileDocument.fromBinary(bytes)!!
        val selinux = decoded.routeConfig.entries().first { it.first == "selinux_state" }.second
        assertEquals(0xffffffc00a942198uL, selinux)

        val broken = map.toMutableMap()
        val route = broken["route"].asValueMap()!!.toMutableMap()
        val body = route["cve_2026_143466"].asValueMap()!!.toMutableMap()
        body.remove("fake_dummy")
        route["cve_2026_143466"] = body
        broken["route"] = route
        val brokenErrors = ProfileResolver.validateMerged(broken, "cve_2026_143466", null)
        assertTrue(brokenErrors.any { it.fieldPath.endsWith("fake_dummy") })

        body["fake_dummy"] = 0
        val zeroErrors = ProfileResolver.validateMerged(broken, "cve_2026_143466", null)
        assertTrue(zeroErrors.any { it.fieldPath.endsWith("fake_dummy") })
    }

    @Test
    fun `mismatched backend route and legacy profiles are rejected`() {
        val dirty_frag = dirty_fragMap()
        assertTrue(ProfileResolver.validateMerged(dirty_frag, "cve_2026_143466", null).isNotEmpty())
        val old = HoconSupport.parseValue(
            """
            release = "5.1"
            kernel_major = 5
            route {
              tcp_zerocopy {
                compact_waiter = 1
              }
            }
            """.trimIndent(),
        ).asValueMap()!!
        assertEquals(null, SchemaNormalizer.parse(old, StrategySource.BUILTIN_EXACT, "old.conf"))
    }
}
