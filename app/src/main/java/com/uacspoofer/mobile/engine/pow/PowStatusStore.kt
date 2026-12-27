package com.uacspoofer.mobile.engine.pow

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

enum class PowPhase {
    IDLE,
    STARTING,
    OUTER,
    INNER,
    BRIDGING,
    CONNECTED,
    FAILED,
}

enum class PowStepState {
    RUNNING,
    DONE,
    FAILED,
}

data class PowStep(
    val text: String,
    val state: PowStepState,
    val sniAttempts: List<String>? = null,
)

internal enum class PowAutoPath(val id: String, val transport: String, val ip: String) {
    H2_V4("h2_v4", "h2", "v4"),
    H2_V6("h2_v6", "h2", "v6"),
    H3_V4("h3_v4", PowCoreConfig.NATIVE_H3_STUN, "v4"),
    XHOPE(PowCoreConfig.NATIVE_XHOPE, PowCoreConfig.NATIVE_XHOPE, "both"),
    WIREGUARD_C6("wg_c6", PowCoreConfig.NATIVE_WIREGUARD_C6, "both");

    fun peerFamily(peer: String): String = when {
        peer.isBlank() -> ip
        peer.startsWith("[") -> "v6"
        else -> "v4"
    }
}

internal enum class PowAutoState {
    WAITING, TESTING, VALIDATING, AVAILABLE, CARRYING, SELECTED, FAILED, SKIPPED, STOPPED;

    val active: Boolean get() = this == CARRYING || this == SELECTED
    val searching: Boolean get() = this == WAITING || this == TESTING || this == VALIDATING
}

internal data class PowAutoRoute(
    val path: PowAutoPath,
    val state: PowAutoState = PowAutoState.WAITING,
    val peer: String = "",
    val sni: String = "",
)

data class PowUiStatus(
    val phase: PowPhase = PowPhase.IDLE,
    val progressPercent: Int = 0,
    val detail: String = "",
    val outerLabel: String = "",
    val exitRegion: String = "",
    val steps: List<PowStep> = emptyList(),
) {
    companion object {
        val Idle = PowUiStatus()
    }
}

object PowStatusStore {
    internal const val H3_STUN_SCAN_PREFIX = "h3_stun_scan "
    private val mutableStatus = MutableStateFlow(PowUiStatus.Idle)
    val status: StateFlow<PowUiStatus> = mutableStatus.asStateFlow()
    private val mutableAutoRoutes = MutableStateFlow<List<PowAutoRoute>>(emptyList())
    internal val autoRoutes = mutableAutoRoutes.asStateFlow()

    internal fun beginAutoRoutes(paths: List<PowAutoPath> = PowAutoPath.entries) {
        PowScanStore.reset()
        mutableAutoRoutes.value = paths.map { PowAutoRoute(it) }
    }

    internal fun autoRoute(path: PowAutoPath, state: PowAutoState, peer: String, sni: String) {
        mutableAutoRoutes.update { routes ->
            routes.map { route ->
                when {
                    route.path == path && route.state == PowAutoState.STOPPED &&
                        (state == PowAutoState.TESTING || state == PowAutoState.FAILED) -> route
                    route.path == path && state == PowAutoState.FAILED && peer.isBlank() ->
                        route.copy(state = state)
                    route.path == path -> PowAutoRoute(path, state, peer, sni)
                    state.active && route.state.active -> route.copy(state = PowAutoState.STOPPED)
                    state == PowAutoState.SELECTED && route.state.searching -> route.copy(state = PowAutoState.STOPPED)
                    else -> route
                }
            }
        }
    }

    internal fun confirmAutoRoute() {
        mutableAutoRoutes.update { routes ->
            routes.map { route ->
                if (route.state == PowAutoState.CARRYING) route.copy(state = PowAutoState.SELECTED) else route
            }
        }
        stopPendingAutoRoutes()
    }

    internal fun outerLabel(label: String) {
        mutableStatus.update { it.copy(outerLabel = label) }
    }

    internal fun stopPendingAutoRoutes() {
        mutableAutoRoutes.update { routes ->
            routes.map { route ->
                if (route.state.searching) route.copy(state = PowAutoState.STOPPED) else route
            }
        }
    }

    internal fun h3StunScan(state: PowAutoState, peer: String = "") {
        mutableStatus.update { current ->
            if (current.phase != PowPhase.OUTER) return@update current
            val steps = current.steps.toMutableList()
            val index = steps.indexOfLast { it.text.startsWith(H3_STUN_SCAN_PREFIX) }
            val previous = steps.getOrNull(index)
            if (state == PowAutoState.SKIPPED ||
                state == PowAutoState.STOPPED && previous?.state != PowStepState.RUNNING
            ) return@update current

            val address = peer.ifBlank { previous?.text?.removePrefix(H3_STUN_SCAN_PREFIX)?.substringAfter(' ', "").orEmpty() }
            val step = h3ScanStep(state, address)
            if (state.active) {
                if (previous?.state == PowStepState.RUNNING) {
                    steps[index] = PowStep("${H3_STUN_SCAN_PREFIX}scanned $address", PowStepState.DONE)
                }
                steps += step
            } else if (index >= 0 && previous?.text?.startsWith("${H3_STUN_SCAN_PREFIX}selected ") != true) {
                steps[index] = step
            } else {
                val last = steps.lastOrNull()
                if (last?.state == PowStepState.RUNNING && last.sniAttempts == null) {
                    steps[steps.lastIndex] = last.copy(state = PowStepState.DONE)
                }
                steps += step
            }
            current.copy(steps = steps.takeLast(24))
        }
    }

    private fun h3ScanStep(state: PowAutoState, address: String): PowStep {
        val outcome = when (state) {
            PowAutoState.SELECTED, PowAutoState.CARRYING, PowAutoState.AVAILABLE, PowAutoState.STOPPED -> PowStepState.DONE
            PowAutoState.FAILED -> PowStepState.FAILED
            else -> PowStepState.RUNNING
        }
        return PowStep("$H3_STUN_SCAN_PREFIX${state.name.lowercase()} $address", outcome)
    }

    private fun PowStep.isH3Scan(): Boolean = text.startsWith(H3_STUN_SCAN_PREFIX)

    fun update(
        phase: PowPhase,
        progressPercent: Int = 0,
        detail: String = "",
        outerLabel: String = mutableStatus.value.outerLabel,
        exitRegion: String = mutableStatus.value.exitRegion,
    ) {
        if (phase == PowPhase.STARTING) {
            mutableAutoRoutes.value = emptyList()
            PowScanStore.reset()
        }
        val current = mutableStatus.value
        mutableStatus.value = PowUiStatus(
            phase = phase,
            progressPercent = progressPercent.coerceIn(0, 100),
            detail = detail,
            outerLabel = outerLabel,
            exitRegion = exitRegion,
            steps = current.steps.map { step ->
                when {
                    phase == PowPhase.FAILED && step.isH3Scan() && step.state == PowStepState.RUNNING ->
                        h3ScanStep(PowAutoState.FAILED, step.text.removePrefix(H3_STUN_SCAN_PREFIX).substringAfter(' ', ""))
                    phase != PowPhase.OUTER && step.sniAttempts != null && step.state == PowStepState.RUNNING ->
                        step.copy(text = "sni_failed ", state = PowStepState.FAILED)
                    else -> step
                }
            },
        )
        if (detail.isNotBlank()) note(detail)
        if (phase == PowPhase.CONNECTED) finish(PowStepState.DONE)
        if (phase == PowPhase.FAILED) finish(PowStepState.FAILED)
        if (phase == PowPhase.FAILED) stopPendingAutoRoutes()
    }

    fun sni(event: String, detail: String) {
        mutableStatus.update { current ->
            if (current.phase != PowPhase.OUTER) return@update current
            val previous = current.steps.lastOrNull { it.sniAttempts != null }
            val attempts = previous?.sniAttempts.orEmpty()
            val history = if (event == "sni_retry") {
                (attempts + detail).distinct().takeLast(32)
            } else attempts
            val state = when (event) {
                "sni_failed" -> PowStepState.FAILED
                "sni_ready", "sni_manual" -> PowStepState.DONE
                else -> PowStepState.RUNNING
            }
            val steps = current.steps.filter { it.sniAttempts == null }.map { step ->
                if (step.state == PowStepState.RUNNING && !step.isH3Scan()) step.copy(state = PowStepState.DONE) else step
            }
            val row = PowStep("$event $detail", state, history)
            current.copy(steps = steps.takeLast(23) + row)
        }
    }

    fun pulse(text: String) {
        val clean = text.trim().take(180)
        if (clean.isEmpty()) return
        val current = mutableStatus.value
        val steps = current.steps.toMutableList()
        val last = steps.lastOrNull()
        if (last != null && last.state == PowStepState.RUNNING && last.text.startsWith("Scan ")) {
            if (last.text == clean) return
            steps[steps.lastIndex] = last.copy(text = clean)
            mutableStatus.value = current.copy(steps = steps)
            return
        }
        note(clean)
    }

    fun scan(text: String, outcome: String) {
        val clean = text.trim().take(180)
        if (clean.isEmpty()) return
        val state = when (outcome) {
            "trying" -> PowStepState.RUNNING
            "accepted" -> PowStepState.DONE
            else -> PowStepState.FAILED
        }
        val current = mutableStatus.value
        val steps = current.steps.toMutableList()
        val last = steps.lastOrNull()
        if (last != null && last.state == PowStepState.RUNNING && last.text.startsWith("Scan ")) {
            steps[steps.lastIndex] = PowStep(clean, state)
            mutableStatus.value = current.copy(steps = steps)
            return
        }
        if (last != null && last.state == PowStepState.RUNNING && last.sniAttempts == null && !last.isH3Scan()) {
            steps[steps.lastIndex] = last.copy(state = PowStepState.DONE)
        }
        steps += PowStep(clean, state)
        mutableStatus.value = current.copy(steps = steps.takeLast(24))
    }

    fun note(text: String, failed: Boolean = false, outerStage: Boolean = false) {
        val clean = text.trim().take(180)
        if (clean.isEmpty()) return
        val current = mutableStatus.value
        if (outerStage && current.phase != PowPhase.OUTER) return
        val steps = current.steps.toMutableList()
        val last = steps.lastOrNull()
        if (last != null && last.text == clean) return
        if (last != null && last.state == PowStepState.RUNNING && last.sniAttempts == null && !last.isH3Scan()) {
            steps[steps.lastIndex] = last.copy(state = PowStepState.DONE)
        }
        steps += PowStep(clean, if (failed) PowStepState.FAILED else PowStepState.RUNNING)
        mutableStatus.value = current.copy(
            detail = if (outerStage) clean else current.detail,
            steps = steps.takeLast(24),
        )
    }

    private fun finish(state: PowStepState) {
        val current = mutableStatus.value
        val last = current.steps.lastOrNull() ?: return
        if (last.state != PowStepState.RUNNING) return
        val steps = current.steps.toMutableList()
        steps[steps.lastIndex] = last.copy(state = state)
        mutableStatus.value = current.copy(steps = steps)
    }

    fun reset() {
        mutableStatus.value = PowUiStatus.Idle
        mutableAutoRoutes.value = emptyList()
        PowScanStore.reset()
    }
}

enum class PowAttemptState { PENDING, RUNNING, FAILED, DONE }

data class PowAttempt(val label: String, val state: PowAttemptState)

/** Connection methods tried one after another, so the report can ring each one. */
object PowAttemptStore {
    private val flow = MutableStateFlow<List<PowAttempt>>(emptyList())
    val attempts: StateFlow<List<PowAttempt>> = flow.asStateFlow()

    fun begin(labels: List<String>) {
        flow.value = labels.map { PowAttempt(it, PowAttemptState.PENDING) }
    }

    fun mark(label: String, state: PowAttemptState) {
        flow.update { list -> list.map { if (it.label == label) it.copy(state = state) else it } }
    }

    fun clear() {
        flow.value = emptyList()
    }
}
