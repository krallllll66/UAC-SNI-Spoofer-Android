package com.uacspoofer.mobile.engine.pow

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import org.json.JSONObject

internal data class PowScanProgress(
    val checked: Int = 0,
    val total: Int = 0,
    val answered: Int = 0,
    val current: String = "",
)

internal enum class PowScanOutcome(val id: String) {
    OK("ok"), TIMEOUT("timeout"), REJECTED("rejected"), NO_DATA("no_data"),
    TLS("tls"), UNREACHABLE("unreachable"), CLOSED("closed");

    companion object {
        fun of(id: String): PowScanOutcome = entries.firstOrNull { it.id == id } ?: CLOSED
    }
}

internal data class PowScanResult(
    val id: Long,
    val path: PowAutoPath,
    val peer: String,
    val outcome: PowScanOutcome,
    val millis: Long,
)

internal data class PowScanState(
    val lanes: Map<PowAutoPath, PowScanProgress> = emptyMap(),
    val results: List<PowScanResult> = emptyList(),
) {
    val checked: Int get() = lanes.values.sumOf { it.checked }

    fun latency(path: PowAutoPath, peer: String): Long? =
        results.firstOrNull { it.path == path && it.peer == peer && it.outcome == PowScanOutcome.OK }?.millis
}

internal object PowScanStore {
    private const val KEEP_GOOD = 40
    private const val KEEP_FAILED = 120
    private val mutableState = MutableStateFlow(PowScanState())
    private var nextId = 0L
    val state = mutableState.asStateFlow()

    fun reset() {
        mutableState.value = PowScanState()
    }

    @Synchronized
    fun apply(event: JSONObject) {
        val path = PowAutoPath.entries.firstOrNull { it.id == event.optString("lane") } ?: return
        val batch = event.optJSONArray("results")
        val fresh = (0 until (batch?.length() ?: 0)).mapNotNull { index ->
            batch?.optJSONObject(index)?.let { item ->
                add(path, item.optString("peer"), item.optString("result"), item.optLong("ms"))
            }
        }
        publish(
            path,
            PowScanProgress(
                checked = event.optInt("checked"),
                total = event.optInt("total"),
                answered = event.optInt("ok"),
                current = event.optString("current"),
            ),
            fresh,
        )
    }

    private fun add(path: PowAutoPath, peer: String, result: String, millis: Long) =
        PowScanResult(nextId++, path, peer, PowScanOutcome.of(result), millis)

    internal fun publish(path: PowAutoPath, progress: PowScanProgress, fresh: List<PowScanResult>) {
        mutableState.update { current ->
            var good = 0
            var failed = 0
            val results = (fresh.asReversed() + current.results).filter {
                if (it.outcome == PowScanOutcome.OK) good++ < KEEP_GOOD else failed++ < KEEP_FAILED
            }
            PowScanState(current.lanes + (path to progress), results)
        }
    }
}
