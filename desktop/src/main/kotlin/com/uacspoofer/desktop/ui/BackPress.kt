package com.uacspoofer.desktop.ui

import java.awt.AWTEvent
import java.awt.Component
import java.awt.Toolkit
import java.awt.Window
import java.awt.event.AWTEventListener
import java.awt.event.KeyEvent
import java.awt.event.MouseEvent
import javax.swing.SwingUtilities

class BackPress {
    class Handler(var enabled: Boolean, var onBack: () -> Unit)

    private val handlers = ArrayList<Handler>()

    fun add(handler: Handler) {
        handlers += handler
    }

    fun remove(handler: Handler) {
        handlers -= handler
    }

    fun press(): Boolean {
        val handler = handlers.lastOrNull { it.enabled } ?: return false
        handler.onBack()
        return true
    }

    companion object {
        private const val MOUSE_BACK = 4

        fun installMouseBack(window: Window): AutoCloseable {
            val listener = AWTEventListener { event ->
                val source = event.source as? Component ?: return@AWTEventListener
                if (event.id == MouseEvent.MOUSE_PRESSED && (event as MouseEvent).button == MOUSE_BACK &&
                    (source === window || SwingUtilities.getWindowAncestor(source) === window)
                ) {
                    event.consume()
                    val target = window.mostRecentFocusOwner ?: source
                    for (id in intArrayOf(KeyEvent.KEY_PRESSED, KeyEvent.KEY_RELEASED)) {
                        target.dispatchEvent(
                            KeyEvent(target, id, System.currentTimeMillis(), 0, KeyEvent.VK_ESCAPE, '\u001b'),
                        )
                    }
                }
            }
            Toolkit.getDefaultToolkit().addAWTEventListener(listener, AWTEvent.MOUSE_EVENT_MASK)
            return AutoCloseable { Toolkit.getDefaultToolkit().removeAWTEventListener(listener) }
        }
    }
}
