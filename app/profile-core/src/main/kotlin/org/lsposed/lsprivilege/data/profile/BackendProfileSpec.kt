package org.lsposed.lsprivilege.data.profile

import org.lsposed.lsprivilege.data.asValueList
import org.lsposed.lsprivilege.data.asValueMap
import org.lsposed.lsprivilege.data.parseU64Value
import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.component.FrontendKind
import org.lsposed.lsprivilege.data.route.DirtyFragRouteFields
import org.lsposed.lsprivilege.data.route.RouteKind
import org.lsposed.lsprivilege.data.route.Uar143466RouteFields

/** Named PRIV1 v2 wire section carrying key -> 64-bit value pairs. */
data class WireSection(
    val name: String,
    val entries: List<Pair<String, ULong>>,
)

data class BackendCapabilities(
    val needsCpuPair: Boolean,
    val supportsFallbackRoute: Boolean,
    val supportsOfflineImageExtract: Boolean,
    val supportsLegacyV1Import: Boolean,
    val supportsAutoProbe: Boolean = true,
) {
    companion object {
        val None = BackendCapabilities(
            needsCpuPair = false,
            supportsFallbackRoute = false,
            supportsOfflineImageExtract = false,
            supportsLegacyV1Import = false,
            supportsAutoProbe = false,
        )
    }
}

enum class FieldValueKind { INT, BOOL, ENUM, TEXT }

data class FieldDescriptor(
    val path: String,
    val kind: FieldValueKind = FieldValueKind.INT,
    val required: Boolean = false,
    val enumOptions: List<String> = emptyList(),
)

interface BackendProfileSpec {
    val kind: BackendKind
    val defaultFrontend: FrontendKind
    val allowedFrontends: Set<FrontendKind>
    val allowedRoutes: List<RouteKind>
    val capabilities: BackendCapabilities
    val runSteps: List<String>
    val allowedTopLevelKeys: Set<String>
    val generalExecutionPaths: List<String>

    fun validate(
        profile: Map<String, Any?>,
        route: String?,
        fallbackTo: String?,
    ): List<ConfigError>

    fun extraWireSections(profile: Map<String, Any?>): List<WireSection> = emptyList()
}

object BackendRegistry {
    val CommonV2TopLevelKeys: Set<String> = setOf(
        "schema_version", "id", "title", "release", "kernel_major",
        "frontend", "backend", "pipeline", "match", "strategy",
        "recommend_shizuku", "route", "fallback", "config", "execution",
        "requires",
    )

    val CommonHandoffExecutionPaths: List<String> = listOf(
        "execution.handoff.pre_dispatch_settle_ms",
        "execution.handoff.module_poll_attempts",
        "execution.handoff.module_poll_interval_ms",
        "execution.handoff.enforce_poll_attempts",
        "execution.handoff.enforce_poll_interval_ms",
    )

    fun specFor(kind: BackendKind): BackendProfileSpec = when (kind) {
        BackendKind.DirtyFrag -> DirtyFragSpec
        BackendKind.Cve2026_143466 -> Cve2026_143466Spec
    }

    fun allSpecs(): List<BackendProfileSpec> = BackendKind.entries.map(::specFor)
}

abstract class RouteConfigBackendSpec(
    override val kind: BackendKind,
    override val allowedRoutes: List<RouteKind>,
    private val routeKeys: List<String>,
    private val zeroAllowedKeys: Set<String> = emptySet(),
    override val runSteps: List<String>,
) : BackendProfileSpec {
    override val defaultFrontend: FrontendKind = FrontendKind.Direct
    override val allowedFrontends: Set<FrontendKind> = setOf(FrontendKind.Direct)
    override val capabilities: BackendCapabilities = BackendCapabilities(
        needsCpuPair = false,
        supportsFallbackRoute = false,
        supportsOfflineImageExtract = false,
        supportsLegacyV1Import = false,
        supportsAutoProbe = true,
    )
    override val allowedTopLevelKeys: Set<String> = BackendRegistry.CommonV2TopLevelKeys
    override val generalExecutionPaths: List<String> = emptyList()

    override fun validate(
        profile: Map<String, Any?>,
        route: String?,
        fallbackTo: String?,
    ): List<ConfigError> {
        val errors = mutableListOf<ConfigError>()
        for (key in profile.keys) {
            if (key !in allowedTopLevelKeys) {
                errors += ConfigError(key, "unknown top-level key")
            }
        }
        val version = SchemaNormalizer.schemaVersionOf(profile)
        if (version != 2) {
            errors += ConfigError("schema_version", "unsupported schema_version $version; expected 2")
        }
        val id = (profile["id"] as? String) ?: (profile["release"] as? String)
        if (id.isNullOrBlank()) errors += ConfigError("id", "missing strategy id")

        val pipeline = profile["pipeline"].asValueMap()
        val pipelineFrontend = pipeline?.get("frontend") as? String
        val pipelineBackend = pipeline?.get("backend") as? String
        if (pipelineFrontend != null && FrontendKind.fromToken(pipelineFrontend) != FrontendKind.Direct) {
            errors += ConfigError("pipeline.frontend", "requires frontend direct")
        }
        if (pipelineBackend != null && BackendKind.fromToken(pipelineBackend) != kind) {
            errors += ConfigError("pipeline.backend", "pipeline backend must be ${kind.token}")
        }
        if (route == null || allowedRoutes.none { it.token == route }) {
            errors += ConfigError("route", "requires route ${allowedRoutes.first().token}")
        }
        if (fallbackTo != null && fallbackTo != "none") {
            errors += ConfigError("fallback.to", "${kind.token} does not support fallback routes")
        }
        val routeMap = profile["route"].asValueMap()?.get(route ?: allowedRoutes.first().token).asValueMap()
        if (routeMap == null) {
            errors += ConfigError("route.${allowedRoutes.first().token}", "missing route configuration")
        } else {
            for (key in routeKeys) {
                val value = routeMap[key]
                if (value == null) {
                    errors += ConfigError("route.$route.$key", "missing")
                } else {
                    val v = parseU64Value(value)
                    if (v == null) {
                        errors += ConfigError("route.$route.$key", "must be an unsigned 64-bit integer")
                    } else if (v == 0uL && key !in zeroAllowedKeys) {
                        errors += ConfigError("route.$route.$key", "must be non-zero")
                    }
                }
            }
        }
        errors += ProfileResolver.validateRequires(profile)
        return errors
    }

    /**
     * Route fields are serialized by NativeProfileDocument.routeSection() from
     * KeyValueRouteConfig; flatten the same route map here for schema
     * export/diagnostics.
     */
    override fun extraWireSections(profile: Map<String, Any?>): List<WireSection> = emptyList()
}

object DirtyFragSpec : RouteConfigBackendSpec(
    kind = BackendKind.DirtyFrag,
    allowedRoutes = listOf(RouteKind.DIRTY_FRAG),
    routeKeys = DirtyFragRouteFields.keys,
    zeroAllowedKeys = setOf("soft_reboot", "disable_modules", "vendor_target_index", "hook_target_index"),
    runSteps = listOf("preflight", "patch_helper", "patch_module", "patch_hook", "trigger", "handoff"),
)

object Cve2026_143466Spec : RouteConfigBackendSpec(
    kind = BackendKind.Cve2026_143466,
    allowedRoutes = listOf(RouteKind.CVE_2026_143466),
    routeKeys = Uar143466RouteFields.keys,
    runSteps = listOf("leak", "triggers", "oracle", "write", "handoff"),
)

fun integralValue(value: Any?): Long? = when (value) {
    is Byte -> value.toLong()
    is Short -> value.toLong()
    is Int -> value.toLong()
    is Long -> value
    else -> null
}
