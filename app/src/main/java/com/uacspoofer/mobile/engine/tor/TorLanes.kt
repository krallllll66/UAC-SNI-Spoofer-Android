package com.uacspoofer.mobile.engine.tor

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class TorLaneState {
    WAITING,
    TRYING,
    ANSWERED,
    SELECTED,
    FAILED,
    EMPTY,
    STOPPED;

    val searching: Boolean get() = this == WAITING || this == TRYING || this == ANSWERED
}

data class TorLane(
    val kind: TorTransport,
    val state: TorLaneState = TorLaneState.WAITING,
    val total: Int = 0,
    val tried: Int = 0,
    val failed: Int = 0,
    val peer: String = "",
    val millis: Int = 0,
    val split: Boolean = false,
    val note: String = "",
    internal val inFlight: Set<String> = emptySet(),
    internal val seen: Set<String> = emptySet(),
)

data class TorPtReport(
    val method: String,
    val key: String,
    val result: String,
    val millis: Int,
    val split: Boolean,
    val reason: String = "",
) {
    val ok: Boolean get() = result == "ok"
    val failed: Boolean get() = result == "fail"

    val lookupFailed: Boolean get() = failed && reason.contains("lookup error", ignoreCase = true)

    val datesRefused: Boolean get() = failed && reason.contains("certificate has expired or is not yet valid", ignoreCase = true)

    val notYetValid: Boolean get() = datesRefused && reason.contains(" is before ")

    companion object {
        private val DIAL = Regex(
            """uac-pt dial method=(\w+) key=(\S+) result=(\w+) ms=(\d+) split=(true|false)(?: reason=(.*))?""",
        )
        private val EVENT = Regex("""uac-pt event method=(\w+) (.*)""")

        fun parse(line: String): TorPtReport? {
            val match = DIAL.find(line) ?: return null
            return TorPtReport(
                method = match.groupValues[1],
                key = match.groupValues[2],
                result = match.groupValues[3],
                millis = match.groupValues[4].toIntOrNull() ?: 0,
                split = match.groupValues[5] == "true",
                reason = match.groupValues[6].trim(),
            )
        }

        fun parseEvent(line: String): Pair<String, String>? =
            EVENT.find(line)?.let { it.groupValues[1] to it.groupValues[2].trim() }
    }
}

internal object TorLaneBoard {
    fun begin(pool: List<WebTunnelBridge>, kinds: List<TorTransport>): List<TorLane> = kinds.map { kind ->
        val total = pool.count { it.kind == kind }
        TorLane(kind, if (total == 0) TorLaneState.EMPTY else TorLaneState.WAITING, total)
    }

    fun wave(lanes: List<TorLane>, bridges: List<WebTunnelBridge>): List<TorLane> = lanes.map { lane ->
        val mine = bridges.filter { it.kind == lane.kind }
        if (mine.isEmpty() || lane.state == TorLaneState.SELECTED) return@map lane
        val fresh = mine.filter { it.reportKey !in lane.seen }
        val seen = lane.seen + fresh.map { it.reportKey }
        lane.copy(
            state = if (lane.state == TorLaneState.ANSWERED) lane.state else TorLaneState.TRYING,
            tried = seen.size,
            peer = if (lane.state == TorLaneState.ANSWERED) lane.peer else (fresh.firstOrNull() ?: mine.first()).label,
            inFlight = lane.inFlight + fresh.map { it.reportKey },
            seen = seen,
            note = if (lane.note == SCANNING) "" else lane.note,
        )
    }

    fun report(lanes: List<TorLane>, report: TorPtReport): List<TorLane> = lanes.map { lane ->
        if (lane.kind.id != report.method || !lane.state.searching) return@map lane
        when {
            report.ok -> lane.copy(
                state = TorLaneState.ANSWERED,
                peer = labelOf(lane, report.key),
                millis = report.millis,
                split = report.split,
            )
            report.failed && report.key in lane.inFlight -> {
                val left = lane.inFlight - report.key
                val failed = lane.failed + 1
                val exhausted = left.isEmpty() && lane.tried >= lane.total && lane.state == TorLaneState.TRYING
                lane.copy(
                    state = if (exhausted) TorLaneState.FAILED else lane.state,
                    failed = failed,
                    inFlight = left,
                )
            }
            else -> lane
        }
    }

    fun note(lanes: List<TorLane>, method: String, text: String): List<TorLane> = lanes.map { lane ->
        when {
            lane.kind.id != method || !lane.state.searching -> lane
            lane.kind == TorTransport.SNOWFLAKE && text == SNOWFLAKE_CONNECTED ->
                lane.copy(state = TorLaneState.ANSWERED, note = "")
            else -> lane.copy(note = text.take(80))
        }
    }

    const val SNOWFLAKE_CONNECTED = "connected"
    const val SCANNING = "scanning bridges"

    fun selected(lanes: List<TorLane>, winner: WebTunnelBridge?): List<TorLane> {
        val kind = winner?.kind
            ?: lanes.firstOrNull { it.state == TorLaneState.ANSWERED }?.kind
        return lanes.map { lane ->
            when {
                lane.kind == kind -> lane.copy(state = TorLaneState.SELECTED, peer = winner?.label ?: lane.peer, note = "")
                lane.state.searching -> lane.copy(state = TorLaneState.STOPPED, note = "")
                else -> lane
            }
        }
    }

    fun failed(lanes: List<TorLane>): List<TorLane> = lanes.map { lane ->
        if (lane.state.searching) lane.copy(state = TorLaneState.FAILED, note = "") else lane
    }

    private fun labelOf(lane: TorLane, key: String): String =
        if (lane.kind == TorTransport.SNOWFLAKE) lane.peer.ifBlank { key } else key
}

object TorLanes {
    private val mutable = MutableStateFlow<List<TorLane>>(emptyList())
    val lanes: StateFlow<List<TorLane>> = mutable.asStateFlow()

    private val unreachableKeys = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    private val wrongIdentityEndpoints = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val WRONG_IDENTITY = Regex("""Tried connecting to router at (\S+) .*identity keys were not as expected""")

    internal fun wrongIdentityEndpoint(line: String): String? = WRONG_IDENTITY.find(line)?.groupValues?.get(1)

    internal fun wrongIdentity(bridges: List<WebTunnelBridge>): List<WebTunnelBridge> {
        val seen = wrongIdentityEndpoints.toSet()
        if (seen.isEmpty()) return emptyList()
        return bridges.filter { "${it.address}:${it.port}" in seen || "[${it.address}]:${it.port}" in seen }
    }

    private val answeredMillis = java.util.concurrent.ConcurrentHashMap<String, Int>()

    private val datesRefusedKeys = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val notYetValidKeys = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    internal fun clockRefused(): Boolean = notYetValidKeys.size >= CLOCK_BRIDGES

    internal const val CLOCK_BRIDGES = 2

    internal fun expiredBridges(): Int = (datesRefusedKeys - notYetValidKeys).size

    internal fun anyAnswered(): Boolean = answeredMillis.isNotEmpty()

    internal fun quickestAnswerMs(bridges: List<WebTunnelBridge>): Int? = bridges
        .filter { it.kind != TorTransport.SNOWFLAKE }
        .mapNotNull { answeredMillis["${it.transport}:${it.reportKey}"] }
        .minOrNull()

    private val described = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()
    private val DESCRIPTOR = Regex("""new bridge descriptor .*?\$([0-9A-Fa-f]{40})""")

    internal fun descriptorOf(line: String): String? = DESCRIPTOR.find(line)?.groupValues?.get(1)?.uppercase()

    internal fun isUsable(bridge: WebTunnelBridge): Boolean = bridge.fingerprint.uppercase() in described

    internal fun fastestAnswered(bridges: List<WebTunnelBridge>, max: Int): List<WebTunnelBridge> {
        val wrong = wrongIdentity(bridges).toSet()
        return bridges
            .filter { it.kind != TorTransport.SNOWFLAKE && it !in wrong }
            .mapNotNull { bridge -> answeredMillis["${bridge.transport}:${bridge.reportKey}"]?.let { bridge to it } }
            .sortedBy { it.second }
            .map { it.first }
            .distinctBy { it.fingerprint.ifBlank { it.raw } }
            .take(max)
    }

    internal fun begin(pool: List<WebTunnelBridge>, kinds: List<TorTransport>) {
        answeredMillis.clear()
        datesRefusedKeys.clear()
        notYetValidKeys.clear()
        described.clear()
        unreachableKeys.clear()
        wrongIdentityEndpoints.clear()
        mutable.value = TorLaneBoard.begin(pool, kinds)
    }

    internal fun unreachable(): Set<String> = unreachableKeys.toSet()

    internal fun wave(bridges: List<WebTunnelBridge>) = mutable.update { TorLaneBoard.wave(it, bridges) }

    internal fun note(kind: TorTransport, text: String) = mutable.update { TorLaneBoard.note(it, kind.id, text) }

    internal fun onLogLine(line: String) {
        if (!line.contains("uac-pt ")) {
            if (line.contains("identity keys were not")) wrongIdentityEndpoint(line)?.let { wrongIdentityEndpoints += it }
            if (line.contains("new bridge descriptor")) descriptorOf(line)?.let { described += it }
            return
        }
        TorPtReport.parse(line)?.let { report ->
            if (report.failed && !report.lookupFailed) unreachableKeys += "${report.method}:${report.key}"
            if (report.datesRefused) datesRefusedKeys += "${report.method}:${report.key}"
            if (report.notYetValid) notYetValidKeys += "${report.method}:${report.key}"
            if (report.ok) answeredMillis.merge("${report.method}:${report.key}", report.millis, ::minOf)
            mutable.update { TorLaneBoard.report(it, report) }
        }
        TorPtReport.parseEvent(line)?.let { (method, text) -> mutable.update { TorLaneBoard.note(it, method, text) } }
    }

    internal fun selected(winner: WebTunnelBridge?) = mutable.update { TorLaneBoard.selected(it, winner) }

    internal fun failed() = mutable.update { TorLaneBoard.failed(it) }

    fun reset() {
        answeredMillis.clear()
        datesRefusedKeys.clear()
        notYetValidKeys.clear()
        described.clear()
        unreachableKeys.clear()
        wrongIdentityEndpoints.clear()
        mutable.value = emptyList()
    }
}
