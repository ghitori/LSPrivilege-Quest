package org.lsposed.lsprivilege.boot

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.PowerManager
import android.util.Log
import kotlinx.coroutines.runBlocking
import org.lsposed.lsprivilege.data.AndroidLSPrivilegeRepository
import java.io.File

/** Runs the auto-probe exploit queue after BOOT_COMPLETED when enabled. */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        if (!BootAutomation.isBootAutoStartEnabled(context)) return
        if (File("/dev/df").exists()) {
            Log.i(TAG, "boot auto-start skipped: /dev/df already exists")
            return
        }
        val appContext = context.applicationContext
        val power = appContext.getSystemService(PowerManager::class.java)
        val wakeLock = power?.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "lsprivilege:boot",
        )?.apply { acquire(WAKELOCK_TIMEOUT_MS) }
        Thread({
            val repository = AndroidLSPrivilegeRepository(appContext)
            try {
                val code = runBlocking {
                    repository.runBootAutoStart { line -> Log.i(TAG, line.trim()) }
                }
                Log.i(TAG, "boot auto-start finished rc=$code")
            } catch (error: Throwable) {
                Log.e(TAG, "boot auto-start failed", error)
            } finally {
                runCatching { repository.close() }
                runCatching { if (wakeLock?.isHeld == true) wakeLock.release() }
            }
        }, "lsprivilege-boot").start()
    }

    private companion object {
        const val TAG = "LSPrivilegeBoot"
        const val WAKELOCK_TIMEOUT_MS = 10 * 60 * 1000L
    }
}
