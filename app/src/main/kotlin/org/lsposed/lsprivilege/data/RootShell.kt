package org.lsposed.lsprivilege.data

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.IOException
import java.util.concurrent.TimeUnit

/** Root shell helpers used by the rooted home-page switches. */
internal class RootShell {
    private data class CommandResult(val exitCode: Int, val output: String) {
        val success: Boolean get() = exitCode == 0
    }

    suspend fun checkRootAccess(timeoutSeconds: Long = SU_TIMEOUT_SECONDS): Boolean = withContext(Dispatchers.IO) {
        val result = runSuCommand("id -u", timeoutSeconds) ?: return@withContext false
        result.success && lastNonEmptyLine(result.output) == "0"
    }

    suspend fun isWirelessAdbEnabled(): Boolean? = withContext(Dispatchers.IO) {
        val result = runSuCommand("getprop $WIRELESS_ADB_PROPERTY", COMMAND_TIMEOUT_SECONDS)
            ?: return@withContext null
        if (!result.success) return@withContext null
        wirelessAdbEnabledValue(result.output)
    }

    suspend fun setWirelessAdbEnabled(enabled: Boolean): Boolean = withContext(Dispatchers.IO) {
        val command = if (enabled) {
            "setprop $WIRELESS_ADB_PROPERTY $WIRELESS_ADB_PORT"
        } else {
            "setprop $WIRELESS_ADB_PROPERTY \"\""
        }
        val result = runSuCommand(command, COMMAND_TIMEOUT_SECONDS) ?: return@withContext false
        result.success
    }

    suspend fun isSystemUpdateDisabled(): Boolean? = withContext(Dispatchers.IO) {
        val disableOta = readProperty(DISABLE_OTA_PROPERTY) ?: return@withContext null
        val otaEnabled = readProperty(OTA_ENABLED_PROPERTY) ?: return@withContext null
        val rlsuEnabled = readProperty(RLSU_ENABLED_PROPERTY) ?: return@withContext null
        val disabled = systemUpdateDisabledValues(disableOta, otaEnabled, rlsuEnabled)
        if (disabled) {
            val normalized = isDisableOtaDisabled(disableOta) &&
                isOtaEnabledDisabled(otaEnabled) &&
                isRlsuEnabledDisabled(rlsuEnabled)
            if (!normalized) setSystemUpdateProps(true)
        }
        disabled
    }

    suspend fun setSystemUpdateDisabled(enabled: Boolean): Boolean = withContext(Dispatchers.IO) {
        setSystemUpdateProps(enabled)
    }

    private fun readProperty(property: String): String? {
        val result = runSuCommand("getprop $property", COMMAND_TIMEOUT_SECONDS) ?: return null
        if (!result.success) return null
        return lastNonEmptyLine(result.output)
    }

    private fun setSystemUpdateProps(disabled: Boolean): Boolean {
        val command = if (disabled) {
            "setprop $DISABLE_OTA_PROPERTY $DISABLE_OTA_DISABLED && " +
                "setprop $OTA_ENABLED_PROPERTY $OTA_ENABLED_DISABLED && " +
                "setprop $RLSU_ENABLED_PROPERTY $RLSU_ENABLED_DISABLED"
        } else {
            "setprop $DISABLE_OTA_PROPERTY $DISABLE_OTA_ALLOWED && " +
                "setprop $OTA_ENABLED_PROPERTY $OTA_ENABLED_ALLOWED && " +
                "setprop $RLSU_ENABLED_PROPERTY $RLSU_ENABLED_ALLOWED"
        }
        val result = runSuCommand(command, COMMAND_TIMEOUT_SECONDS) ?: return false
        return result.success
    }

    private fun runSuCommand(command: String, timeoutSeconds: Long): CommandResult? {
        val process = try {
            ProcessBuilder("su", "-c", command)
                .redirectErrorStream(true)
                .start()
        } catch (_: IOException) {
            return null
        } catch (_: SecurityException) {
            return null
        }
        val output = StringBuilder()
        val reader = Thread {
            runCatching {
                process.inputStream.bufferedReader(Charsets.UTF_8).useLines { lines ->
                    lines.forEach { line ->
                        synchronized(output) {
                            if (output.isNotEmpty()) output.append('\n')
                            output.append(line)
                        }
                    }
                }
            }
        }.apply {
            name = "root-shell-reader"
            isDaemon = true
            start()
        }
        val finished = try {
            process.waitFor(timeoutSeconds, TimeUnit.SECONDS)
        } catch (_: InterruptedException) {
            Thread.currentThread().interrupt()
            false
        }
        if (!finished) {
            process.destroy()
            if (!process.waitFor(2, TimeUnit.SECONDS)) process.destroyForcibly()
        }
        runCatching { reader.join(1000) }
        runCatching { process.inputStream.close() }
        val text = synchronized(output) { output.toString() }
        val exitCode = if (finished) runCatching { process.exitValue() }.getOrDefault(-1) else -1
        return CommandResult(exitCode, text)
    }

    companion object {
        private const val WIRELESS_ADB_PROPERTY = "persist.adb.tcp.port"
        private const val WIRELESS_ADB_PORT = "5555"
        private const val DISABLE_OTA_PROPERTY = "persist.debug.oculus.disableota"
        private const val OTA_ENABLED_PROPERTY = "persist.ovr.ota.enabled"
        private const val RLSU_ENABLED_PROPERTY = "persist.ovr.rlsu.enabled"
        private const val DISABLE_OTA_DISABLED = "1"
        private const val DISABLE_OTA_ALLOWED = "0"
        private const val OTA_ENABLED_DISABLED = "0"
        private const val OTA_ENABLED_ALLOWED = "1"
        private const val RLSU_ENABLED_DISABLED = "1"
        private const val RLSU_ENABLED_ALLOWED = "0"
        private const val SU_TIMEOUT_SECONDS = 20L
        private const val COMMAND_TIMEOUT_SECONDS = 10L

        private fun lastNonEmptyLine(output: String): String =
            output.lineSequence().map { it.trim() }.lastOrNull { it.isNotEmpty() }.orEmpty()

        internal fun wirelessAdbEnabledValue(output: String): Boolean {
            val value = lastNonEmptyLine(output)
            return value.isNotEmpty() && value != "0"
        }

        private fun isDisableOtaDisabled(value: String): Boolean =
            lastNonEmptyLine(value).let { it == DISABLE_OTA_DISABLED || it.equals("true", ignoreCase = true) }

        private fun isOtaEnabledDisabled(value: String): Boolean =
            lastNonEmptyLine(value).let { it == OTA_ENABLED_DISABLED || it.equals("false", ignoreCase = true) }

        private fun isRlsuEnabledDisabled(value: String): Boolean =
            lastNonEmptyLine(value).let { it == RLSU_ENABLED_DISABLED || it.equals("true", ignoreCase = true) }

        internal fun systemUpdateDisabledValues(
            disableOta: String,
            otaEnabled: String,
            rlsuEnabled: String,
        ): Boolean = isDisableOtaDisabled(disableOta) ||
            isOtaEnabledDisabled(otaEnabled) ||
            isRlsuEnabledDisabled(rlsuEnabled)
    }
}
