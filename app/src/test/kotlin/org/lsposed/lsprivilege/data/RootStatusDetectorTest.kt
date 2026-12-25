package org.lsposed.lsprivilege.data

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.lsposed.lsprivilege.domain.model.RootStatusSource
import java.nio.file.Files

class RootStatusDetectorTest {
    @Test
    fun `root marker is scoped to the current kernel boot id`() {
        val dir = Files.createTempDirectory("root-status").toFile()
        var bootId = "boot-1"
        val detector = RootStatusDetector(dir) { bootId }

        assertFalse(detector.detect().rooted)

        detector.markRooted()
        java.io.File(dir, RootStatusDetector.KsudVersionFileName).writeText("v3.3.2\n")
        val rooted = detector.detect()
        assertTrue(rooted.rooted)
        assertEquals(RootStatusSource.MARKER, rooted.source)
        assertEquals("v3.3.2", rooted.ksudVersion)

        bootId = "boot-2"
        assertFalse(detector.detect().rooted)
    }
}
