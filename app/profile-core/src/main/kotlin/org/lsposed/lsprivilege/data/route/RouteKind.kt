package org.lsposed.lsprivilege.data.route

/**
 * Semantic route selector, mirroring the native kRoute* wire values.
 * Each exploit backend owns one route extension section carrying its
 * dynamically loaded kernel configuration.
 */
enum class RouteKind(
    val wire: UInt,
    val token: String,
    private val fieldNames: List<String>,
) {
    DIRTY_FRAG(1u, "dirty_frag", DirtyFragRouteFields.keys),
    CVE_2026_143466(2u, "cve_2026_143466", Uar143466RouteFields.keys),
    ;

    fun emptyConfig(): RouteConfig = KeyValueRouteConfig(emptyMap())

    fun buildConfig(value: (String) -> Long?): RouteConfig =
        KeyValueRouteConfig.from(token, fieldNames, value)

    companion object {
        fun fromToken(token: String?): RouteKind? = entries.firstOrNull { it.token == token }

        fun fromWire(wire: UInt): RouteKind? = entries.firstOrNull { it.wire == wire }
    }
}
