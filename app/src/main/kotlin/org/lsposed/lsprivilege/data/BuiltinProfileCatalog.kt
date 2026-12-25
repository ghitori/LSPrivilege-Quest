package org.lsposed.lsprivilege.data

import android.content.Context
import org.lsposed.lsprivilege.data.profile.SchemaNormalizer
import org.lsposed.lsprivilege.data.profile.StrategyDescriptor
import org.lsposed.lsprivilege.data.profile.StrategySource

/**
 * Runtime catalogue of the bundled profiles, loaded from kernel_profiles/
 * index.conf on first use. Keeps the assets as the single source of truth
 * (replaces the former build-time SupportedKernels code generation).
 */
internal class BuiltinProfileCatalog(context: Context) {
    private val assetLoader = AssetConfigLoader(context)

    private data class Entry(
        val release: String,
        val recommendShizuku: Boolean,
    )

    private val entries: List<Entry> by lazy { loadEntries() }

    private val strategyCache: List<StrategyDescriptor> by lazy { loadStrategies() }

    /** All bundled exact profiles + generic strategies normalized into [StrategyDescriptor]. */
    fun strategyDescriptors(): List<StrategyDescriptor> = strategyCache

    private fun loadStrategies(): List<StrategyDescriptor> = runCatching {
        val index = readAsset("$BuiltinDirectory/index.conf")
            ?.let { HoconSupport.parseValue(it).asValueMap() } ?: return emptyList()
        val out = mutableListOf<StrategyDescriptor>()
        index["profiles"].asValueList().orEmpty().forEach { raw ->
            val entry = raw.asValueMap() ?: return@forEach
            val release = entry["release"] as? String ?: return@forEach
            val file = entry["file"] as? String ?: return@forEach
            if (release.isEmpty() || file.isEmpty() || isTemplate(release)) return@forEach
            val parsed = readAsset("$BuiltinDirectory/$file")
                ?.let { HoconSupport.parseValue(it).asValueMap() } ?: return@forEach
            SchemaNormalizer.parse(parsed, StrategySource.BUILTIN_EXACT, file)?.let(out::add)
        }
        index["strategies"].asValueList().orEmpty().forEach { raw ->
            val entry = raw.asValueMap() ?: return@forEach
            val file = entry["file"] as? String ?: return@forEach
            if (file.isEmpty()) return@forEach
            val parsed = readAsset("$BuiltinDirectory/$file")
                ?.let { HoconSupport.parseValue(it).asValueMap() } ?: return@forEach
            SchemaNormalizer.parse(parsed, StrategySource.BUILTIN_GENERIC, file)?.let(out::add)
        }
        out
    }.getOrDefault(emptyList())

    /* Templates are authoring scaffolds, never a device match: a device whose
     * release is only covered by a template must stay "unsupported". */
    private fun isTemplate(release: String): Boolean = release.endsWith("-template")

    val unames: Set<String> by lazy {
        entries.mapTo(linkedSetOf()) { it.release }.filterTo(linkedSetOf()) { !isTemplate(it) }
    }

    val recommendShizuku: Set<String> by lazy {
        entries.filter { it.recommendShizuku }.mapTo(linkedSetOf()) { it.release }
    }

    private fun loadEntries(): List<Entry> = runCatching {
        val index = readAsset("$BuiltinDirectory/index.conf")
            ?.let { HoconSupport.parseValue(it).asValueMap() } ?: return emptyList()
        val profiles = index["profiles"].asValueList() ?: return emptyList()
        profiles.mapNotNull { raw ->
            val entry = raw.asValueMap() ?: return@mapNotNull null
            val release = entry["release"] as? String ?: ""
            val file = entry["file"] as? String ?: ""
            if (release.isEmpty() || file.isEmpty()) return@mapNotNull null
            val profile = readAsset("$BuiltinDirectory/$file")
                ?.let { HoconSupport.parseValue(it).asValueMap() } ?: return@mapNotNull null
            Entry(
                release,
                recommendShizuku = (profile["recommend_shizuku"] as? Number)?.toLong() == 1L,
            )
        }
    }.getOrDefault(emptyList())

    private fun readAsset(path: String): String? =
        assetLoader.load(path).takeIf { it.isNotBlank() }

    private companion object {
        const val BuiltinDirectory = "kernel_profiles"
    }
}
