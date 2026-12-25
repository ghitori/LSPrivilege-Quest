package org.lsposed.lsprivilege.data

import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.component.FrontendKind
import org.lsposed.lsprivilege.data.profile.BackendRegistry
import org.lsposed.lsprivilege.data.profile.StrategyDescriptor
import org.lsposed.lsprivilege.data.profile.WireSection
import org.lsposed.lsprivilege.data.route.NoRouteConfig
import org.lsposed.lsprivilege.data.route.RouteConfig
import org.lsposed.lsprivilege.data.route.RouteKind
import java.nio.ByteBuffer
import java.nio.ByteOrder

/**
 * Typed mirror of the native wire v2 document (`profile/binary.cpp`).
 *
 * v2 is object-sectioned: the header is followed by a list of named sections,
 * each holding `field name -> u64` entries. Presence is carried by key
 * occurrence (an omitted field is not the same as a provided 0), the u64 is a
 * raw bit container, and values are never clamped. Only the active route's
 * `route.*` section is written or accepted.
 */
data class NativeProfileDocument(
    val release: String,
    val routeKind: UInt,
    val kernelMajor: UInt,
    val recommendShizuku: UInt,
    val fallbackRoute: UInt,
    val safeMode: UInt,
    /** Auto soft-reboot after exploit success (meta.soft_reboot). */
    val softReboot: UInt = 0u,
    /** Route-specific configuration; never part of the shared schema. */
    val routeConfig: RouteConfig,
    val frontendKind: UShort = FrontendDirect,
    val backendKind: UShort = BackendDirtyFrag,
    /** Backend-owned extension sections (e.g. `backend.<name>`). */
    val extraSections: List<WireSection> = emptyList(),
) {
    fun toBinary(): ByteArray {
        val releaseBytes = release.toByteArray(Charsets.UTF_8)
        require(releaseBytes.size <= 0xffff) { "release is too long" }
        val sections = sections()
        var size = HeaderSize + releaseBytes.size + 2
        for (section in sections) {
            size += 1 + section.name.toByteArray(Charsets.UTF_8).size + 4
            for ((key, _) in section.entries) {
                size += 1 + key.toByteArray(Charsets.UTF_8).size + 8
            }
        }
        val buffer = ByteBuffer.allocate(size).order(ByteOrder.LITTLE_ENDIAN)
        buffer.putInt(Magic.toInt())
        buffer.putShort(Version.toShort())
        buffer.putShort(frontendKind.toShort())
        buffer.putShort(backendKind.toShort())
        buffer.putShort(routeKind.toShort())
        buffer.putShort(releaseBytes.size.toShort())
        buffer.putShort(Reserved.toShort())
        buffer.put(releaseBytes)
        buffer.putShort(sections.size.toShort())
        for (section in sections) {
            val nameBytes = section.name.toByteArray(Charsets.UTF_8)
            buffer.put(nameBytes.size.toByte())
            buffer.put(nameBytes)
            buffer.putInt(section.entries.size)
            for ((key, value) in section.entries) {
                val keyBytes = key.toByteArray(Charsets.UTF_8)
                buffer.put(keyBytes.size.toByte())
                buffer.put(keyBytes)
                buffer.putLong(value.toLong())
            }
        }
        return buffer.array()
    }

    private fun sections(): List<Section> = buildList {
        add(
            Section(
                "meta",
                listOf(
                    "kernel_major" to kernelMajor.toULong(),
                    "recommend_shizuku" to recommendShizuku.toULong(),
                    "fallback_route" to fallbackRoute.toULong(),
                    "safe_mode" to safeMode.toULong(),
                    "soft_reboot" to softReboot.toULong(),
                ),
            ),
        )
        routeSection()?.let(::add)
        for (extra in extraSections) {
            if (extra.entries.isNotEmpty()) {
                add(Section(extra.name, extra.entries))
            }
        }
    }

    private fun routeSection(): Section? {
        val kind = RouteKind.fromWire(routeKind) ?: return null
        val entries = routeConfig.entries()
        return if (entries.isEmpty()) null else Section(routeSectionName(kind.wire), entries)
    }

    companion object {
        const val Magic = 0x0D000721u

        /** Wire v2 container version (object sections). */
        const val Version: UShort = 2u

        private const val FrontendDirect: UShort = 1u
        private const val BackendDirtyFrag: UShort = 1u
        private const val BackendCve2026143466: UShort = 2u
        private const val HeaderSize = 16
        private const val Reserved: UShort = 0u

        fun routeKind(route: String?): UInt = RouteKind.fromToken(route)?.wire ?: 0u

        /**
         * Rewrites the `meta.safe_mode` entry of a v2 document to 1, returning a
         * copy, or null when the blob is not a well-formed v2 document. v2 has
         * no fixed slot offset, so the section/entry is located by scanning.
         */
        fun patchSafeMode(document: ByteArray): ByteArray? {
            if (document.size < HeaderSize) return null
            val buffer = ByteBuffer.wrap(document).order(ByteOrder.LITTLE_ENDIAN)
            if (buffer.int.toUInt() != Magic) return null
            if (buffer.short.toUShort() != Version) return null
            buffer.short // frontend
            buffer.short // backend
            buffer.short // middleware
            val releaseLength = buffer.short.toInt() and 0xffff
            buffer.short // reserved
            if (buffer.remaining() < releaseLength + 2) return null
            buffer.position(buffer.position() + releaseLength)
            val sectionCount = buffer.short.toInt() and 0xffff
            repeat(sectionCount) {
                if (buffer.remaining() < 1) return null
                val nameLength = buffer.get().toInt() and 0xff
                if (buffer.remaining() < nameLength + 4) return null
                val nameBytes = ByteArray(nameLength)
                buffer.get(nameBytes)
                val entryCount = buffer.int.toUInt().toLong()
                var entry = 0L
                while (entry < entryCount) {
                    if (buffer.remaining() < 1) return null
                    val keyLength = buffer.get().toInt() and 0xff
                    if (buffer.remaining() < keyLength + 8) return null
                    val keyBytes = ByteArray(keyLength)
                    buffer.get(keyBytes)
                    val valueOffset = buffer.position()
                    buffer.long // value
                    if (String(nameBytes, Charsets.UTF_8) == "meta" &&
                        String(keyBytes, Charsets.UTF_8) == "safe_mode"
                    ) {
                        val copy = document.copyOf()
                        ByteBuffer.wrap(copy)
                            .order(ByteOrder.LITTLE_ENDIAN)
                            .putLong(valueOffset, 1L)
                        return copy
                    }
                    entry++
                }
            }
            return null
        }

        fun fromBinary(bytes: ByteArray): NativeProfileDocument? {
            if (bytes.size < HeaderSize) return null
            val buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
            if (buffer.int.toUInt() != Magic) return null
            if (buffer.short.toUShort() != Version) return null
            val frontend = buffer.short.toUShort()
            val backend = buffer.short.toUShort()
            val middleware = buffer.short.toUShort()
            if (FrontendKind.fromWire(frontend.toInt()) == null) return null
            if (BackendKind.fromWire(backend.toInt()) == null) return null
            val kind = RouteKind.fromWire(middleware.toUInt()) ?: return null
            if (backend == BackendDirtyFrag && kind != RouteKind.DIRTY_FRAG) return null
            if (backend == BackendCve2026143466 && kind != RouteKind.CVE_2026_143466) return null
            val releaseLength = buffer.short.toInt() and 0xffff
            buffer.short // reserved
            if (buffer.remaining() < releaseLength + 2) return null
            val releaseBytes = ByteArray(releaseLength)
            buffer.get(releaseBytes)
            val release = String(releaseBytes, Charsets.UTF_8)

            val builder = Builder(release, kind, frontend, backend)
            val activeRoute = routeSectionName(kind.wire)
            val sectionCount = buffer.short.toInt() and 0xffff
            repeat(sectionCount) {
                if (buffer.remaining() < 1) return null
                val nameLength = buffer.get().toInt() and 0xff
                if (buffer.remaining() < nameLength + 4) return null
                val nameBytes = ByteArray(nameLength)
                buffer.get(nameBytes)
                val name = String(nameBytes, Charsets.UTF_8)
                val entryCount = buffer.int.toUInt().toLong()
                var entry = 0L
                while (entry < entryCount) {
                    if (buffer.remaining() < 1) return null
                    val keyLength = buffer.get().toInt() and 0xff
                    if (buffer.remaining() < keyLength + 8) return null
                    val keyBytes = ByteArray(keyLength)
                    buffer.get(keyBytes)
                    val raw = buffer.long.toULong()
                    /* A route section only applies to the document's own route;
                     * other-route sections are consumed but never merged. */
                    if (!name.startsWith("route.") || name == activeRoute) {
                        builder.apply(name, String(keyBytes, Charsets.UTF_8), raw)
                    }
                    entry++
                }
            }
            return builder.build()
        }

        /** Builds a v2 wire document for any backend/strategy descriptor. */
        fun fromStrategy(
            descriptor: StrategyDescriptor,
            runtimeRelease: String,
            resolvedProfile: Map<String, Any?>,
            softReboot: Boolean = false,
            value: (String) -> Long?,
        ): NativeProfileDocument {
            val base = from(
                release = runtimeRelease,
                route = descriptor.route?.token,
                fallbackTo = descriptor.fallbackRoute?.token,
                value = value,
            )
            val spec = BackendRegistry.specFor(descriptor.backend)
            return base.copy(
                frontendKind = descriptor.frontend.wire.toUShort(),
                backendKind = descriptor.backend.wire.toUShort(),
                recommendShizuku = if (descriptor.recommendShizuku) 1u else base.recommendShizuku,
                softReboot = if (softReboot) 1u else 0u,
                extraSections = spec.extraWireSections(resolvedProfile),
            )
        }

        /** Builds the document from resolved profile values by dotted path. */
        fun from(
            release: String,
            route: String?,
            fallbackTo: String?,
            value: (String) -> Long?,
        ): NativeProfileDocument {
            fun vu(path: String): UInt = value(path)?.toUInt() ?: 0u
            val routeConfig = RouteKind.fromToken(route)?.buildConfig(value) ?: NoRouteConfig
            return NativeProfileDocument(
                release = release,
                routeKind = routeKind(route),
                kernelMajor = vu("kernel_major"),
                recommendShizuku = vu("recommend_shizuku"),
                fallbackRoute = routeKind(fallbackTo),
                safeMode = 0u,
                softReboot = 0u,
                routeConfig = routeConfig,
            )
        }

        /** Section-scoped entry accumulator used by [fromBinary]. */
        private class Builder(
            private val release: String,
            private val routeKind: RouteKind?,
            private val frontendKind: UShort = FrontendDirect,
            private val backendKind: UShort = BackendDirtyFrag,
        ) {
            private var metaKernelMajor = 0u
            private var metaRecommendShizuku = 0u
            private var metaFallbackRoute = 0u
            private var metaSafeMode = 0u
            private var metaSoftReboot = 0u
            private var routeConfig: RouteConfig = routeKind?.emptyConfig() ?: NoRouteConfig
            private val extraBySection = LinkedHashMap<String, MutableList<Pair<String, ULong>>>()

            fun apply(section: String, key: String, raw: ULong) {
                if (section.startsWith("route.")) {
                    routeConfig = routeConfig.apply(key, raw)
                    return
                }
                when (section) {
                    "meta" -> when (key) {
                        "kernel_major" -> metaKernelMajor = raw.toUInt()
                        "recommend_shizuku" -> metaRecommendShizuku = raw.toUInt()
                        "fallback_route" -> metaFallbackRoute = raw.toUInt()
                        "safe_mode" -> metaSafeMode = raw.toUInt()
                        "soft_reboot" -> metaSoftReboot = raw.toUInt()
                    }

                    else -> if (section.startsWith("backend.")) {
                        extraBySection.getOrPut(section) { mutableListOf() }
                            .add(key to raw)
                    }
                }
            }

            fun build(): NativeProfileDocument = NativeProfileDocument(
                release = release,
                routeKind = routeKind?.wire ?: 0u,
                kernelMajor = metaKernelMajor,
                recommendShizuku = metaRecommendShizuku,
                fallbackRoute = metaFallbackRoute,
                safeMode = metaSafeMode,
                softReboot = metaSoftReboot,
                routeConfig = routeConfig,
                frontendKind = frontendKind,
                backendKind = backendKind,
                extraSections = extraBySection.map { (name, entries) -> WireSection(name, entries) },
            )
        }
    }
}

private data class Section(val name: String, val entries: List<Pair<String, ULong>>)

private fun routeSectionName(route: UInt): String = when (RouteKind.fromWire(route)) {
    RouteKind.DIRTY_FRAG -> "route.dirty_frag"
    RouteKind.CVE_2026_143466 -> "route.cve_2026_143466"
    null -> ""
}
