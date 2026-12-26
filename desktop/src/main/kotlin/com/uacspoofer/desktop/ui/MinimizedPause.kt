package com.uacspoofer.desktop.ui

import java.awt.Frame
import java.awt.event.WindowAdapter
import java.awt.event.WindowEvent
import javax.swing.JFrame

object MinimizedPause {
    fun install(window: JFrame): AutoCloseable {
        val listener = object : WindowAdapter() {
            override fun windowStateChanged(event: WindowEvent) {
                window.contentPane.isVisible = event.newState and Frame.ICONIFIED == 0
            }
        }
        window.addWindowStateListener(listener)
        return AutoCloseable { window.removeWindowStateListener(listener) }
    }
}