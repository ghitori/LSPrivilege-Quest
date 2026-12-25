package org.lsposed.lsprivilege.data

import org.lsposed.lsprivilege.data.route.RouteKind

/**
 * Single authority for one fully resolved profile.
 *
 * The semantic identity (route enum, capabilities) lives here, while
 * [NativeProfileDocument] remains the v2 codec so the verified byte layout
 * stays authoritative.
 */
internal data class Profile(
    val document: NativeProfileDocument,
) {
    val release: String get() = document.release

    fun toBinary(): ByteArray = document.toBinary()

    companion object {
        /** Forward: resolved values by dotted path -> authority. */
        fun fromValueMap(
            release: String,
            route: RouteKind?,
            fallbackTo: RouteKind?,
            value: (String) -> Long?,
        ): Profile? {
            val document = NativeProfileDocument.from(
                release = release,
                route = route?.token,
                fallbackTo = fallbackTo?.token,
                value = value,
            )
            return if (RouteKind.fromWire(document.routeKind) == null) null else Profile(document)
        }
    }
}
