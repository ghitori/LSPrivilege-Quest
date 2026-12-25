package org.lsposed.lsprivilege.data

import org.lsposed.lsprivilege.domain.model.RootStatus
import org.lsposed.lsprivilege.domain.model.RootStatusSource
import java.io.File

/** Detects KernelSU root state for the current boot and reads the recorded ksud version. */
class RootStatusDetector(
    filesDir: File,
    private val readBootId: () -> String? = { DirtyBootStateCodec.readCurrentBootId() },
) {
    private val marker = File(filesDir, MarkerFileName)
    private val versionFile = File(filesDir, KsudVersionFileName)

    fun detect(): RootStatus {
        val bootId = readBootId()
        val rooted = if (!bootId.isNullOrBlank() && markerIsCurrent(bootId)) {
            RootStatus(rooted = true, source = RootStatusSource.MARKER)
        } else if (kernelModuleLoaded()) {
            RootStatus(rooted = true, source = RootStatusSource.KERNEL_MODULE)
        } else {
            RootStatus(rooted = false, source = RootStatusSource.NONE)
        }
        return if (rooted.rooted) rooted.copy(ksudVersion = readKsudVersion()) else rooted
    }

    private fun readKsudVersion(): String? = runCatching {
        versionFile.takeIf { it.isFile }?.readText()?.trim()?.takeIf { it.isNotEmpty() }
    }.getOrNull()

    fun markRooted() {
        val bootId = readBootId()?.takeIf { it.isNotBlank() } ?: return
        runCatching { marker.writeText("$bootId\n") }
    }

    private fun markerIsCurrent(bootId: String): Boolean = runCatching {
        marker.isFile && marker.readText().trim() == bootId
    }.getOrDefault(false)

    private fun kernelModuleLoaded(): Boolean = runCatching {
        File("/proc/modules").isFile && File("/proc/modules").useLines { lines ->
            lines.any { it.startsWith("kernelsu ") }
        }
    }.getOrDefault(false)

    companion object {
        const val MarkerFileName = ".lsprivilege_root_owned"
        const val KsudVersionFileName = ".lsprivilege_ksud_version"
    }
}
