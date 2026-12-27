// SCD-COR Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - SCD-COR Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover SCD-COR Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

package com.uacspoofer.mobile.engine

import android.content.Context
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.engine.tor.TorStatusStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

class EngineModeStore private constructor(context: Context) {
    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val mutableMode = MutableStateFlow(loadInitialMode())
    val mode: StateFlow<EngineMode> = mutableMode.asStateFlow()

    private fun loadInitialMode(): EngineMode {
        val stored = EngineMode.fromStored(prefs.getString(KEY_MODE, null))
        val introApplied = prefs.getBoolean(EngineDirectIntro.FLAG_KEY, false)
        val resolved = EngineDirectIntro.resolve(stored, introApplied)
        if (!introApplied || resolved != stored) {
            prefs.edit()
                .putString(KEY_MODE, resolved.id)
                .putBoolean(EngineDirectIntro.FLAG_KEY, true)
                .commit()
            if (!resolved.isTor) TorStatusStore.reset()
            if (!resolved.isPow) com.uacspoofer.mobile.engine.pow.PowStatusStore.reset()
            if (!resolved.isDirect) com.uacspoofer.mobile.engine.direct.DirectStatusStore.reset()
        }
        return resolved
    }

    fun snapshot(): EngineMode = mutableMode.value

    @Synchronized
    fun setMode(mode: EngineMode): EngineModeChangeResult {
        if (mode == mutableMode.value) return EngineModeChangeResult.APPLIED
        if (!canChangeEngineMode(ConnectionStateStore.state.value)) {
            return EngineModeChangeResult.BLOCKED_WHILE_ACTIVE
        }
        prefs.edit().putString(KEY_MODE, mode.id).apply()
        mutableMode.value = mode
        if (!mode.isTor) TorStatusStore.reset()
        if (!mode.isPow) com.uacspoofer.mobile.engine.pow.PowStatusStore.reset()
        if (!mode.isDirect) com.uacspoofer.mobile.engine.direct.DirectStatusStore.reset()
        return EngineModeChangeResult.APPLIED
    }

    @Synchronized
    fun setModeByLadder(mode: EngineMode, persist: Boolean) {
        if (persist && prefs.getString(KEY_MODE, null) != mode.id) prefs.edit().putString(KEY_MODE, mode.id).apply()
        if (mode == mutableMode.value) return
        mutableMode.value = mode
        if (!mode.isTor) TorStatusStore.reset()
        if (!mode.isPow) com.uacspoofer.mobile.engine.pow.PowStatusStore.reset()
        if (!mode.isDirect) com.uacspoofer.mobile.engine.direct.DirectStatusStore.reset()
    }

    fun ladderMemory(): String? = prefs.getString(KEY_LADDER_MEMORY, null)

    fun setLadderMemory(text: String) {
        prefs.edit().putString(KEY_LADDER_MEMORY, text).apply()
    }

    companion object {
        private const val PREFS = "connection_engine_v1"
        private const val KEY_MODE = "engine_mode"
        private const val KEY_LADDER_MEMORY = "ladder_memory"

        @Volatile private var instance: EngineModeStore? = null

        fun get(context: Context): EngineModeStore = instance ?: synchronized(this) {
            instance ?: EngineModeStore(context.applicationContext).also { instance = it }
        }
    }
}
