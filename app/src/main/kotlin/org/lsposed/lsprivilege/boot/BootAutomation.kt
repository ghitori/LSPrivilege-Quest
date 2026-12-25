package org.lsposed.lsprivilege.boot

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import androidx.core.content.edit

/** Persisted boot automation switches. */
object BootAutomation {
    const val PrefsName = "lsprivilege_prefs"
    const val PrefBootAutoStart = "boot_auto_start"
    const val PrefAutoSoftReboot = "auto_soft_reboot"

    private fun prefs(context: Context) =
        context.applicationContext.getSharedPreferences(PrefsName, Context.MODE_PRIVATE)

    fun isBootAutoStartEnabled(context: Context): Boolean =
        prefs(context).getBoolean(PrefBootAutoStart, false)

    fun isAutoSoftRebootEnabled(context: Context): Boolean =
        prefs(context).getBoolean(PrefAutoSoftReboot, false)

    fun setBootAutoStart(context: Context, enabled: Boolean) {
        prefs(context).edit { putBoolean(PrefBootAutoStart, enabled) }
        applyReceiverState(context, enabled)
    }

    fun setAutoSoftReboot(context: Context, enabled: Boolean) {
        prefs(context).edit { putBoolean(PrefAutoSoftReboot, enabled) }
    }

    /** Keeps the manifest receiver's enabled state in sync with the preference. */
    fun syncBootReceiver(context: Context) {
        applyReceiverState(context, isBootAutoStartEnabled(context))
    }

    private fun applyReceiverState(context: Context, enabled: Boolean) {
        val component = ComponentName(context.applicationContext, BootReceiver::class.java)
        runCatching {
            context.applicationContext.packageManager.setComponentEnabledSetting(
                component,
                if (enabled) PackageManager.COMPONENT_ENABLED_STATE_ENABLED
                else PackageManager.COMPONENT_ENABLED_STATE_DISABLED,
                PackageManager.DONT_KILL_APP,
            )
        }
    }
}
