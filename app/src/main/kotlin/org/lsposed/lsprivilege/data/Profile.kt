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
    /** Geometry paths violating the profile rules; never serialized. */
    val invalidPaths: Set<String> = emptySet(),
) {
    val release: String get() = document.release

    /** Resolved route; throws only if a route-less document slipped through. */
    val route: RouteKind
        get() = RouteKind.fromWire(document.routeKind)
            ?: error("profile route is unresolved")

    val fallback: RouteKind? get() = RouteKind.fromWire(document.fallbackRoute)
    val kernelMajor: UInt get() = document.kernelMajor
    val cred: CredTemplate get() = document.cred
    val execution: ExecutionTuning get() = document.execution
    val mmStructSz: UInt? get() = document.mmStructSz

    fun supports(candidate: RouteKind): Boolean = route == candidate

    /** mm_struct stride; a missing or zero value uses [fallback]. */
    fun mmStructStride(fallback: UInt): UInt = mmStructSz?.takeIf { it != 0u } ?: fallback

    fun toBinary(): ByteArray = document.toBinary()

    companion object {
        /** Wraps a decoded document, rejecting an unresolved route. */
        fun fromNativeDocument(
            document: NativeProfileDocument,
            invalidPaths: Set<String> = emptySet(),
        ): Profile? = if (RouteKind.fromWire(document.routeKind) == null) {
            null
        } else {
            Profile(document, invalidPaths)
        }

        /** Reverse: v2 bytes -> authority (UI / debug / tests). */
        fun fromBinary(bytes: ByteArray): Profile? =
            NativeProfileDocument.fromBinary(bytes)?.let { fromNativeDocument(it) }

        /** Forward: resolved values by dotted path -> authority. */
        fun fromValueMap(
            release: String,
            route: RouteKind?,
            fallbackTo: RouteKind?,
            invalidPaths: Set<String> = emptySet(),
            value: (String) -> Long?,
        ): Profile? = fromNativeDocument(
            document = NativeProfileDocument.from(
                release = release,
                route = route?.token,
                fallbackTo = fallbackTo?.token,
                value = value,
            ),
            invalidPaths = invalidPaths,
        )
    }
}
