package org.lsposed.lsprivilege.data.component

/** Frontend component ids; wire values match native FrontendKind. */
enum class FrontendKind(val wire: Int, val token: String) {
    Direct(1, "direct"),
    ;

    companion object {
        fun fromToken(token: String?): FrontendKind? = entries.firstOrNull { it.token == token }

        fun fromWire(wire: Int): FrontendKind? = entries.firstOrNull { it.wire == wire }
    }
}

/** Backend (vulnerability primitive) ids; wire values match native BackendKind. */
enum class BackendKind(val wire: Int, val token: String) {
    DirtyFrag(1, "dirty_frag"),
    Cve2026_143466(2, "cve_2026_143466"),
    ;

    companion object {
        fun fromToken(token: String?): BackendKind? = entries.firstOrNull { it.token == token }

        fun fromWire(wire: Int): BackendKind? = entries.firstOrNull { it.wire == wire }
    }
}

/** Availability is owned here for the App, mirroring the native catalog. */
object ComponentAvailability {
    fun frontendAvailable(kind: FrontendKind): Boolean = kind == FrontendKind.Direct

    fun backendAvailable(kind: BackendKind): Boolean = kind == BackendKind.DirtyFrag ||
        kind == BackendKind.Cve2026_143466
}
