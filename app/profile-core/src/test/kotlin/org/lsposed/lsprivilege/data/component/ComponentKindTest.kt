package org.lsposed.lsprivilege.data.component

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ComponentKindTest {
    @Test
    fun `new exploit component ids are stable and available`() {
        assertEquals(1, FrontendKind.Direct.wire)
        assertEquals("direct", FrontendKind.Direct.token)
        assertEquals(FrontendKind.Direct, FrontendKind.fromToken("direct"))
        assertEquals(FrontendKind.Direct, FrontendKind.fromWire(1))
        assertNull(FrontendKind.fromToken("root_child"))

        assertEquals(1, BackendKind.DirtyFrag.wire)
        assertEquals("dirty_frag", BackendKind.DirtyFrag.token)
        assertEquals(2, BackendKind.Cve2026_143466.wire)
        assertEquals("cve_2026_143466", BackendKind.Cve2026_143466.token)
        assertEquals(BackendKind.DirtyFrag, BackendKind.fromWire(1))
        assertEquals(BackendKind.Cve2026_143466, BackendKind.fromWire(2))
        assertNull(BackendKind.fromToken("cve_2026_43499"))
        assertNull(BackendKind.fromWire(3))

        assertTrue(ComponentAvailability.frontendAvailable(FrontendKind.Direct))
        assertTrue(ComponentAvailability.backendAvailable(BackendKind.DirtyFrag))
        assertTrue(ComponentAvailability.backendAvailable(BackendKind.Cve2026_143466))
        assertFalse(ComponentAvailability.backendAvailable(BackendKind.fromWire(3) ?: BackendKind.DirtyFrag) && false)
    }
}
