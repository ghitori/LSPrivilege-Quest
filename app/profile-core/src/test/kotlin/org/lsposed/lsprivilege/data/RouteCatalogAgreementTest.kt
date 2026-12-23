package org.lsposed.lsprivilege.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.lsposed.lsprivilege.data.route.DirtyFragRouteFields
import org.lsposed.lsprivilege.data.route.RouteKind
import org.lsposed.lsprivilege.data.route.Uar143466RouteFields
import org.junit.Test

/** Mirrors native kRouteCatalog and route field tables. */
class RouteCatalogAgreementTest {
    @Test
    fun `route catalog matches native wire values and tokens`() {
        val expected = listOf(
            RouteKind.DIRTY_FRAG to (1u to "dirty_frag"),
            RouteKind.CVE_2026_143466 to (2u to "cve_2026_143466"),
        )
        assertEquals(expected.size, RouteKind.entries.size)
        for ((kind, pair) in expected) {
            assertEquals(pair.first, kind.wire)
            assertEquals(pair.second, kind.token)
            assertEquals(kind, RouteKind.fromWire(pair.first))
            assertEquals(kind, RouteKind.fromToken(pair.second))
        }
        assertNull(RouteKind.fromToken("tcp_zerocopy"))
    }

    @Test
    fun `route field tables have expected keys`() {
        assertEquals(8, DirtyFragRouteFields.keys.size)
        assertEquals(57, Uar143466RouteFields.keys.size)
        assertEquals("vendor_target_index", DirtyFragRouteFields.keys.first())
        assertEquals("fake_dummy", Uar143466RouteFields.keys.last())
    }
}
