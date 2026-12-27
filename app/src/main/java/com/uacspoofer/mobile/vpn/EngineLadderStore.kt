package com.uacspoofer.mobile.vpn

import com.uacspoofer.mobile.engine.EngineMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class EngineLadderPhase {
    NONE,

    SWITCHING,

    TRYING,

    REASON,
}

data class EngineLadderSnapshot(
    val phase: EngineLadderPhase = EngineLadderPhase.NONE,
    val id: Long = 0L,
    val from: EngineMode = EngineMode.XRAY_CF,
    val to: EngineMode = EngineMode.XRAY_CF,
    val refused: Boolean = false,
) {
    val visible: Boolean get() = phase != EngineLadderPhase.NONE
}

object EngineLadderStore {
    private var lastId = 0L
    private var heldExit: EngineMode? = null
    private val current = MutableStateFlow(EngineLadderSnapshot())
    val notice: StateFlow<EngineLadderSnapshot> = current.asStateFlow()

    @Synchronized
    fun switching(from: EngineMode, to: EngineMode): Long {
        val id = ++lastId
        current.value = EngineLadderSnapshot(EngineLadderPhase.SWITCHING, id, from, to)
        return id
    }

    @Synchronized
    fun trying(id: Long): Boolean {
        val now = current.value
        if (now.id != id || now.phase != EngineLadderPhase.SWITCHING || now.refused) return false
        current.value = now.copy(phase = EngineLadderPhase.TRYING)
        return true
    }

    @Synchronized
    fun reason(from: EngineMode, to: EngineMode): Long {
        val id = ++lastId
        current.value = EngineLadderSnapshot(EngineLadderPhase.REASON, id, from, to)
        return id
    }

    @Synchronized
    fun refuse() {
        val now = current.value
        if (now.phase == EngineLadderPhase.SWITCHING) current.value = now.copy(refused = true)
    }

    @Synchronized
    fun refused(id: Long): Boolean = current.value.let { it.id == id && it.refused }

    @Synchronized
    fun holdExit(engine: EngineMode): Boolean {
        val phase = current.value.phase
        if (phase != EngineLadderPhase.SWITCHING && phase != EngineLadderPhase.TRYING) return false
        heldExit = engine
        return true
    }

    @Synchronized
    fun takeExit(working: EngineMode): Boolean {
        if (current.value.phase != EngineLadderPhase.REASON) return false
        val held = heldExit
        heldExit = null
        return held == working
    }

    @Synchronized
    fun clear() {
        current.value = EngineLadderSnapshot()
        heldExit = null
    }

    @Synchronized
    fun clearIf(id: Long) {
        if (current.value.id == id) clear()
    }
}
