package org.lsposed.lsprivilege.data

import org.lsposed.lsprivilege.data.component.BackendKind
import org.lsposed.lsprivilege.data.profile.BackendRegistry
import org.lsposed.lsprivilege.data.profile.DirtyFragSpec

/**
 * Encoding/decoding for the attack step status file written by the app while a
 * native run reports steps over stdio. Parameterized by backend step list so
 * each backend reports and recovers its own step sequence cleanly.
 */
object RunStateCodec {
    /** Default step list for the Dirty Frag backend. */
    val Steps: List<String> = DirtyFragSpec.runSteps

    const val NotStarted = "not_start"
    const val InProgress = "in_progress"
    const val Completed = "completed"

    fun initial(
        updatedAt: Long,
        steps: List<String> = Steps,
        backend: String = BackendKind.DirtyFrag.token,
        strategyId: String? = null,
    ): String = encode(
        steps = steps.associateWith { NotStarted },
        updatedAt = updatedAt,
        backend = backend,
        strategyId = strategyId,
    )

    fun encode(
        steps: Map<String, String>,
        updatedAt: Long,
        backend: String = BackendKind.DirtyFrag.token,
        strategyId: String? = null,
    ): String = buildString {
        append("{\n")
        append("  \"schema_version\": 2,\n")
        append("  \"backend\": \"").append(backend).append("\",\n")
        if (!strategyId.isNullOrBlank()) {
            append("  \"strategy_id\": \"").append(strategyId).append("\",\n")
        }
        append("  \"updated_at\": ").append(updatedAt).append(",\n")
        append("  \"steps\": {\n")
        val entries = steps.entries.toList()
        entries.forEachIndexed { index, (key, value) ->
            append("    \"").append(key).append("\": \"").append(value).append('"')
            if (index + 1 < entries.size) append(',')
            append('\n')
        }
        append("  }\n}\n")
    }

    /**
     * The earliest step left `in_progress` (a panic mid-step), or null.
     * Resolves step ordering from [orderedSteps], falling back to the backend
     * declared in the persisted state file, then [Steps].
     */
    fun parseStuckStep(text: String, orderedSteps: List<String>? = null): String? {
        val root = HoconSupport.parseValue(text) as? Map<*, *> ?: return null
        val steps = root["steps"] as? Map<*, *> ?: return null
        val order = orderedSteps ?: run {
            val backendToken = root["backend"] as? String
            val backend = BackendKind.fromToken(backendToken)
            if (backend != null) BackendRegistry.specFor(backend).runSteps else Steps
        }
        return order.firstOrNull { (steps[it] as? String) == InProgress }
            ?: steps.entries.firstOrNull { (_, v) -> v == InProgress }?.key?.toString()
    }
}
