package org.lsposed.lsprivilege.data

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class RootShellTest {
    @Test
    fun `wireless adb property value enables the switch only when set`() {
        assertFalse(RootShell.wirelessAdbEnabledValue(""))
        assertFalse(RootShell.wirelessAdbEnabledValue("\n"))
        assertFalse(RootShell.wirelessAdbEnabledValue("0"))
        assertTrue(RootShell.wirelessAdbEnabledValue("5555"))
        assertTrue(RootShell.wirelessAdbEnabledValue("5555\n"))
    }

    @Test
    fun `system update disabled when any ota property is disabled`() {
        assertTrue(RootShell.systemUpdateDisabledValues("1", "1", "0"))
        assertTrue(RootShell.systemUpdateDisabledValues("true", "1", "0"))
        assertTrue(RootShell.systemUpdateDisabledValues("0", "0", "0"))
        assertTrue(RootShell.systemUpdateDisabledValues("0", "false", "0"))
        assertTrue(RootShell.systemUpdateDisabledValues("0", "1", "1"))
        assertTrue(RootShell.systemUpdateDisabledValues("0", "1", "true"))
        assertFalse(RootShell.systemUpdateDisabledValues("0", "1", "0"))
        assertFalse(RootShell.systemUpdateDisabledValues("", "", ""))
    }
}
