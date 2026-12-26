// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.engine.direct

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

internal enum class DirectLaneState(val id: String) {
    WAITING("waiting"), TESTING("testing"), AVAILABLE("available"), VALIDATING("validating"),
    SELECTED("selected"), FAILED("failed"), SKIPPED("skipped"), STOPPED("stopped")
}

internal enum class DirectScanOutcome(val id: String) {
    OK("ok"), TIMEOUT("timeout"), REJECTED("rejected"), NO_DATA("no_data"), NO_RELAY("no_relay"),
    NO_TUNNEL("no_tunnel"), TLS("tls"), UNREACHABLE("unreachable"), CLOSED("closed")
}

internal data class DirectLane(
    val state: DirectLaneState = DirectLaneState.WAITING,
    val checked: Int = 0,
    val total: Int = 0,
    val answered: Int = 0,
    val current: String? = null,
    val route: String? = null,
    val latencyMs: Long? = null,
)

internal data class DirectScanResult(
    val id: Long,
    val transport: DirectTransport,
    val peer: String,
    val outcome: DirectScanOutcome,
    val millis: Long,
)

internal data class DirectScanState(
    val lanes: Map<DirectTransport, DirectLane> = emptyMap(),
    val results: List<DirectScanResult> = emptyList(),
) {
    val checked: Int get() = lanes.values.sumOf { it.checked }
    val total: Int get() = lanes.values.sumOf { it.total }

    val parallel: Boolean get() = total > 0

    fun plus(report: String): DirectScanState {
        val lanes = lanes.toMutableMap()
        val fresh = mutableListOf<DirectScanResult>()
        var id = (results.firstOrNull()?.id ?: -1L) + 1
        for (line in report.lineSequence()) {
            val fields = line.split(' ')
            val transport = DirectTransport.fromId(fields.getOrNull(1)) ?: continue
            if (fields[0] == "lane" && fields.size == 9) {
                lanes[transport] = DirectLane(
                    state = DirectLaneState.entries.firstOrNull { it.id == fields[2] } ?: continue,
                    checked = fields[3].toIntOrNull() ?: continue,
                    total = fields[4].toIntOrNull() ?: continue,
                    answered = fields[5].toIntOrNull() ?: continue,
                    current = fields[6].takeUnless { it == "-" },
                    route = fields[7].takeUnless { it == "-" },
                    latencyMs = fields[8].toLongOrNull(),
                )
            } else if (fields[0] == "peer" && fields.size == 5) {
                fresh += DirectScanResult(
                    id++, transport, fields[2],
                    DirectScanOutcome.entries.firstOrNull { it.id == fields[3] } ?: DirectScanOutcome.CLOSED,
                    fields[4].toLongOrNull() ?: 0L,
                )
            }
        }
        var good = 0
        var failed = 0
        val kept = (fresh.asReversed() + results).filter {
            if (it.outcome == DirectScanOutcome.OK) good++ < KEEP_GOOD else failed++ < KEEP_FAILED
        }
        return DirectScanState(lanes, kept)
    }

    private companion object {
        const val KEEP_GOOD = 40
        const val KEEP_FAILED = 120
    }
}

internal object DirectScanStore {
    private val mutableState = MutableStateFlow(DirectScanState())
    val state = mutableState.asStateFlow()

    fun reset() {
        mutableState.value = DirectScanState()
    }

    fun apply(report: String) {
        if (report.isNotEmpty()) mutableState.value = mutableState.value.plus(report)
    }
}
