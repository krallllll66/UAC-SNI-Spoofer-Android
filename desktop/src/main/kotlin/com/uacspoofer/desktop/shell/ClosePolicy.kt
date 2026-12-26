package com.uacspoofer.desktop.shell

import com.uacspoofer.mobile.core.ConnectionState

internal enum class CloseAction { EXIT, HIDE_TO_TRAY, MINIMIZE }

internal object ClosePolicy {
    fun forWindow(state: ConnectionState, blocking: Boolean, trayWorks: Boolean): CloseAction {
        val stays = blocking || state == ConnectionState.CONNECTING || state == ConnectionState.CONNECTED
        return when {
            !stays -> CloseAction.EXIT
            trayWorks -> CloseAction.HIDE_TO_TRAY
            else -> CloseAction.MINIMIZE
        }
    }

    fun forAppButton(state: ConnectionState, blocking: Boolean, trayWorks: Boolean): CloseAction =
        if (state == ConnectionState.CONNECTING) CloseAction.EXIT else forWindow(state, blocking, trayWorks)
}
