package org.lsposed.lsprivilege.data

import android.app.Application
import androidx.core.content.edit
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.lsposed.lsprivilege.data.profile.StrategySource
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config
import java.io.File
import java.nio.file.Files

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class ExporterAgreementTest {
    private val context: Application = RuntimeEnvironment.getApplication()

    @Test
    fun `exporter output matches the app native documents`() = runBlocking {
        val exporterDir = File("../build/kernel-profiles")
        assertTrue("exporter output missing; run build.py profiles", exporterDir.isDirectory)
        val index = HoconSupport.parseValue(
            AssetConfigLoader(context).load("kernel_profiles/index.conf"),
        ).asValueMap() ?: error("index.conf is not an object")
        val expected = index["strategies"].asValueList().orEmpty()
            .mapNotNull { it.asValueMap() }
            .mapNotNull { it["id"] as? String }
            .toSortedSet()
        val actual = exporterDir.listFiles { file -> file.isFile && file.name.endsWith(".bin") }
            .orEmpty().map { it.name.removeSuffix(".bin") }.toSortedSet()
        assertEquals(expected, actual)

        val root = Files.createTempDirectory("exporter-agreement").toFile()
        val controller = AndroidProfileConfigController(
            context = context,
            filesDir = root,
            userProfiles = UserProfileStore(
                directory = root.resolve("user_profiles"),
                assetLoader = AssetConfigLoader(context),
            ),
            preferences = context.getSharedPreferences("exporter-agreement", 0)
                .also { it.edit().clear().commit() },
        )
        val descriptors = BuiltinProfileCatalog(context).strategyDescriptors()
            .filter { it.source == StrategySource.BUILTIN_GENERIC }
            .associateBy { it.id }
        for (id in expected) {
            val descriptor = descriptors[id]
            assertNotNull("$id descriptor missing", descriptor)
            val release = descriptor!!.match.unameExact ?: descriptor.match.kernelVersion ?: id
            val config = controller.loadStrategy(descriptor, release, null)
            assertTrue(config.hasProfile)
            assertEquals(emptySet<String>(), config.invalidPaths)
            val appBytes = controller.nativeDocument(config)
            assertNotNull(appBytes)
            assertArrayEquals(
                "$id exporter differs from app",
                appBytes,
                File(exporterDir, "$id.bin").readBytes(),
            )
        }
    }
}
