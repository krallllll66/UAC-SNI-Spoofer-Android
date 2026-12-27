package com.uacspoofer.desktop.apps

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.uacspoofer.desktop.net.TrafficWay
import com.uacspoofer.desktop.net.tunnel.SplitMode

internal data class ProgramBypassView(
    val mode: SplitMode = SplitMode.ALL,
    val selected: Set<String> = emptySet(),
    val note: BypassNote? = null,
)

internal enum class BypassNote {
    WHOLE_COMPUTER_OFF,

    PROXY_ONLY,

    OLD_HELPER,

    PROXY_KEPT;

    companion object {
        fun of(wholeComputer: Boolean, way: TrafficWay, oldHelper: Boolean, proxyKept: Boolean = false): BypassNote? = when {
            !wholeComputer -> WHOLE_COMPUTER_OFF
            way == TrafficWay.PROXY -> PROXY_ONLY
            way == TrafficWay.TUNNEL && oldHelper -> OLD_HELPER
            way == TrafficWay.TUNNEL && proxyKept -> PROXY_KEPT
            else -> null
        }
    }
}

internal object ProgramBypass {
    var view by mutableStateOf(ProgramBypassView())

    @Volatile
    var onMode: (SplitMode) -> Unit = {}

    @Volatile
    var onSelect: (path: String, selected: Boolean) -> Unit = { _, _ -> }
}

internal class ProgramBypassLink(
    private val routing: ProgramRouting,
    private val wholeComputer: () -> Boolean,
    private val oldHelper: () -> Boolean,
    private val onChange: () -> Unit,
    private val send: () -> Unit,
) {
    fun connect() {
        ProgramBypass.onMode = { mode ->
            routing.mode = mode
            changed()
        }
        ProgramBypass.onSelect = { path, selected ->
            routing.select(path, selected)
            changed()
        }
    }

    private fun changed() {
        onChange()
        send()
    }

    fun show(way: TrafficWay, proxyKept: Boolean) {
        val note = BypassNote.of(wholeComputer(), way, oldHelper(), proxyKept)
        ProgramBypass.view = ProgramBypassView(routing.mode, routing.selected, note)
    }
}
