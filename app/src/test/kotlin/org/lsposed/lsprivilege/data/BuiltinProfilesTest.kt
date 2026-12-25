package org.lsposed.lsprivilege.data

import android.app.Application
import androidx.core.content.edit
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.lsposed.lsprivilege.boot.BootAutomation
import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.profile.DeviceFacts
import org.lsposed.lsprivilege.data.profile.MatchOutcome
import org.lsposed.lsprivilege.data.profile.StrategySource
import org.lsposed.lsprivilege.data.route.RouteKind
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.nio.file.Files

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BuiltinProfilesTest {
    private val context: Application = RuntimeEnvironment.getApplication()

    @Test
    fun `bundled strategies resolve and serialize dynamically`() = runBlocking {
        val catalog = BuiltinProfileCatalog(context)
        val descriptors = catalog.strategyDescriptors()
        assertEquals(63, descriptors.size)
        val byId = descriptors.associateBy { it.id }
        assertEquals(BackendKind.DirtyFrag, byId["dirty_frag-quest3-5.10.240"]?.backend)
        assertEquals(RouteKind.DIRTY_FRAG, byId["dirty_frag-quest3-5.10.240"]?.route)
        assertEquals(BackendKind.Cve2026_143466, byId["uar143466-quest3-52345320035400520"]?.backend)
        assertEquals(RouteKind.CVE_2026_143466, byId["uar143466-quest3-52345320035400520"]?.route)
        assertTrue(descriptors.all { it.source == StrategySource.BUILTIN_GENERIC })
        val dirty = byId["dirty_frag-quest3-5.10.240"]!!
        val uar = byId["uar143466-quest3-52345320035400520"]!!
        assertEquals("5.10.240", dirty.match.kernelVersion)
        assertEquals(null, dirty.match.unameExact)
        assertEquals("5.10.240-g55be3759aea4", uar.match.unameExact)
        assertEquals("52345320035400520", uar.match.buildId)
        assertEquals(null, uar.match.kernelVersion)
        val facts = DeviceFacts(
            unameRelease = "5.10.240-g55be3759aea4",
            buildId = "52345320035400520",
            sdkInt = 35,
        )
        assertTrue(dirty.match.evaluate(facts) is MatchOutcome.Matched)
        assertTrue(dirty.match.evaluate(facts.copy(unameRelease = "5.10.240-different-suffix")) is MatchOutcome.Matched)
        assertTrue(dirty.match.evaluate(facts.copy(unameRelease = "5.10.241-g55be3759aea4")) is MatchOutcome.Rejected)
        assertTrue(uar.match.evaluate(facts) is MatchOutcome.Matched)
        assertTrue(uar.match.evaluate(facts.copy(unameRelease = "5.10.240-different-suffix")) is MatchOutcome.Rejected)
        assertTrue(uar.match.evaluate(facts.copy(buildId = "52083180010100520")) is MatchOutcome.Rejected)
        val other = byId["uar143466-quest3-52083180010100520"]
        assertNotNull(other)
        assertTrue(other!!.match.evaluate(DeviceFacts(
            unameRelease = "5.10.237-g16c343ceed81",
            buildId = "52083180010100520",
        )) is MatchOutcome.Matched)
        assertTrue(other.match.evaluate(facts) is MatchOutcome.Rejected)
        val seriesRule = org.lsposed.lsprivilege.data.profile.StrategyMatchRule(kernelVersion = "5.10")
        assertTrue(seriesRule.evaluate(facts) is MatchOutcome.Matched)
        assertTrue(seriesRule.evaluate(facts.copy(unameRelease = "5.11.1")) is MatchOutcome.Rejected)

        val root = Files.createTempDirectory("builtin-profiles").toFile()
        val controller = AndroidProfileConfigController(
            context = context,
            filesDir = root,
            userProfiles = UserProfileStore(
                directory = root.resolve("user_profiles"),
                assetLoader = AssetConfigLoader(context),
            ),
            preferences = context.getSharedPreferences("builtin-profiles", 0)
                .also { it.edit().clear().commit() },
        )
        val builtinReleases = controller.builtinReleases()
        assertTrue("dirty_frag-quest3-5.10.240" in builtinReleases)
        assertTrue("uar143466-quest3-52345320035400520" in builtinReleases)
        for (descriptor in descriptors) {
            val release = descriptor.match.unameExact ?: descriptor.match.kernelVersion ?: "5.10.240-g55be3759aea4"
            val config = controller.loadStrategy(descriptor, release, null)
            assertTrue(config.hasProfile)
            assertEquals(emptySet<String>(), config.invalidPaths)
            val bytes = controller.nativeDocument(config)
            assertNotNull(bytes)
            val decoded = NativeProfileDocument.fromBinary(bytes!!)
            assertNotNull(decoded)
            assertEquals(descriptor.backend, BackendKind.fromWire(decoded!!.backendKind.toInt()))
            assertEquals(descriptor.route, RouteKind.fromWire(decoded.routeKind))
        }
    }
    @Test
    fun `auto soft reboot switch is carried in profile meta for all schemes`() = runBlocking {
        val prefs = context.getSharedPreferences(BootAutomation.PrefsName, 0)
            .also { it.edit().clear().commit() }
        val root = Files.createTempDirectory("auto-soft-reboot").toFile()
        val controller = AndroidProfileConfigController(
            context = context,
            filesDir = root,
            userProfiles = UserProfileStore(
                directory = root.resolve("user_profiles"),
                assetLoader = AssetConfigLoader(context),
            ),
            preferences = prefs,
        )
        val descriptors = BuiltinProfileCatalog(context).strategyDescriptors()
        val dirty = descriptors.first { it.id == "dirty_frag-quest3-5.10.240" }
        val uar = descriptors.first { it.id == "uar143466-quest3-52345320035400520" }
        fun softRebootMeta(descriptor: org.lsposed.lsprivilege.data.profile.StrategyDescriptor): UInt {
            val config = controller.loadStrategy(descriptor, "5.10.240-g55be3759aea4", null)
            return NativeProfileDocument.fromBinary(controller.nativeDocument(config)!!)!!.softReboot
        }
        BootAutomation.setAutoSoftReboot(context, true)
        assertEquals(1u, softRebootMeta(dirty))
        assertEquals(1u, softRebootMeta(uar))
        BootAutomation.setAutoSoftReboot(context, false)
        assertEquals(0u, softRebootMeta(dirty))
        assertEquals(0u, softRebootMeta(uar))
    }

}
