package org.lsposed.lsprivilege.data.profile

import org.lsposed.lsprivilege.data.asValueList
import org.lsposed.lsprivilege.data.asValueMap
import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.getLongAt

/**
 * Single authority for mapping a merged profile value map onto typed core and
 * route layers. Owns the route-aware field lookup shared by the app and the
 * Gradle exporter, plus fail-closed structural validation.
 */
object ProfileResolver {
    /** Canonical native field lookup: route fields live under route.<token>.*. */
    fun nativeValue(
        profile: Map<String, Any?>,
        route: String?,
        fallbackTo: String?,
        path: String,
    ): Long? {
        if (path == "execution.recommended_cpus.main" ||
            path == "execution.recommended_cpus.consumer"
        ) {
            val slot = path.removePrefix("execution.recommended_cpus.")
            profile.getLongAt("execution.selected_cpus.$slot")?.let { return it }
        }
        if (path.startsWith("route.")) {
            profile.getLongAt(path)?.let { return it }
        }
        route?.let { name ->
            profile.getLongAt("route.$name.$path")?.let { return it }
        }
        if (fallbackTo != null && fallbackTo != "none") {
            profile.getLongAt("fallback.route.$fallbackTo.$path")?.let { return it }
        }
        return profile.getLongAt(path)
    }

    /** Fail-closed structural validation of a merged profile. */
    fun validateMerged(
        profile: Map<String, Any?>,
        route: String?,
        fallbackTo: String?,
    ): List<ConfigError> {
        val version = SchemaNormalizer.schemaVersionOf(profile)
        if (!SchemaNormalizer.isSupportedVersion(version)) {
            return listOf(ConfigError("schema_version", "unsupported schema_version $version"))
        }
        val pipeline = profile["pipeline"].asValueMap()
        val backendToken = (pipeline?.get("backend") as? String)
            ?: (profile["backend"] as? String)
            ?: BackendKind.DirtyFrag.token
        val backend = BackendKind.fromToken(backendToken)
            ?: return listOf(ConfigError("pipeline.backend", "unknown backend $backendToken"))
        return BackendRegistry.specFor(backend).validate(profile, route, fallbackTo)
    }

    fun validateRequires(profile: Map<String, Any?>): List<ConfigError> {
        if (!profile.containsKey("requires")) return emptyList()
        val list = profile["requires"].asValueList()
            ?: return listOf(ConfigError("requires", "must be a list of requirement tokens"))
        val errors = mutableListOf<ConfigError>()
        list.forEachIndexed { index, item ->
            when (item) {
                !is String -> errors += ConfigError("requires[$index]", "must be a string token")
                else -> if (StrategyRequirement.fromToken(item) == null) {
                    errors += ConfigError("requires[$index]", "unknown requirement $item")
                }
            }
        }
        return errors
    }

    /** Flattens the `execution` object into path -> value. */
    fun executionFromMerged(profile: Map<String, Any?>): Map<String, ULong> {
        val execution = profile["execution"] as? Map<*, *> ?: return emptyMap()
        val out = LinkedHashMap<String, ULong>()
        fun walk(prefix: String, node: Map<*, *>) {
            for ((rawKey, value) in node) {
                val key = rawKey.toString()
                val path = if (prefix.isEmpty()) key else "$prefix.$key"
                when (value) {
                    is Map<*, *> -> walk(path, value)
                    is Number -> out[path] = value.toLong().toULong()
                }
            }
        }
        walk("", execution)
        return out
    }
}
