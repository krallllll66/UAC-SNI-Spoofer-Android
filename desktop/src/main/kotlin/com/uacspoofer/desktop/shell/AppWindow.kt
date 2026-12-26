package com.uacspoofer.desktop.shell

import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.awt.ComposeWindow
import androidx.compose.ui.graphics.toArgb
import com.sun.jna.platform.win32.User32
import com.uacspoofer.desktop.ui.BackPress
import com.uacspoofer.desktop.ui.MinimizedPause
import com.uacspoofer.desktop.ui.onWindowKey
import com.uacspoofer.mobile.ui.MainActivity
import com.uacspoofer.mobile.ui.theme.UacColors
import java.awt.Color
import java.awt.Frame
import java.awt.event.ComponentAdapter
import java.awt.event.ComponentEvent
import java.awt.event.WindowAdapter
import java.awt.event.WindowEvent
import javax.swing.Timer
import javax.swing.WindowConstants

@OptIn(ExperimentalComposeUiApi::class)
internal class AppWindow(
    private val activity: MainActivity,
    private val settings: ShellSettings,
    private val onUserClose: () -> Unit,
    private val onCloseApp: () -> Unit,
) {
    val window = ComposeWindow()

    private val remember = Timer(500) { settle() }.apply { isRepeats = false }
    private var revealed = false

    init {
        window.title = Win32.APP_NAME
        window.iconImages = AppIcon.windowImages()
        window.defaultCloseOperation = WindowConstants.DO_NOTHING_ON_CLOSE
        window.addNotify()
        paintFrame()
        val frame = window.insets
        window.minimumSize = WindowPlacement.outer(WindowPlacement.MINIMUM, frame)
        window.bounds = WindowPlacement.place(settings.bounds, WindowPlacement.screens(), frame)
        BackPress.installMouseBack(window)
        MinimizedPause.install(window)
        listen()
        window.setContent(onKeyEvent = activity::onWindowKey) {
            LaunchedEffect(Unit) { snapshotFlow { colors() }.collect { paintFrame() } }
            LaunchedEffect(Unit) {
                // The second frame starts when the first one has been drawn.
                repeat(2) { withFrameNanos {} }
                reveal()
            }
            PhoneColumn { activity.Content(onMinimize = ::minimize, onCloseApp = onCloseApp) }
        }
    }

    private fun listen() {
        window.addWindowListener(object : WindowAdapter() {
            override fun windowClosing(event: WindowEvent) = onUserClose()
        })
        window.addWindowStateListener { report() }
        window.addComponentListener(object : ComponentAdapter() {
            override fun componentShown(event: ComponentEvent) = report()
            override fun componentHidden(event: ComponentEvent) = report()
            override fun componentMoved(event: ComponentEvent) = remember.restart()
            override fun componentResized(event: ComponentEvent) = remember.restart()
        })
    }

    fun open() {
        TitleBar.cloak(window, true)
        window.isVisible = true
        Timer(REVEAL_MS) { reveal() }.apply { isRepeats = false }.start()
    }

    private fun reveal() {
        if (revealed) return
        revealed = true
        TitleBar.cloak(window, false)
    }

    fun show() {
        WindowPlacement.bringBack(window)
        if (!window.isVisible) window.isVisible = true
        if (window.extendedState and Frame.ICONIFIED != 0) {
            window.extendedState = window.extendedState and Frame.ICONIFIED.inv()
            WindowPlacement.bringBack(window)
        }
        window.toFront()
        User32.INSTANCE.SetForegroundWindow(TitleBar.handle(window))
    }

    fun hide() {
        saveBounds()
        window.isVisible = false
    }

    fun minimize() {
        window.extendedState = window.extendedState or Frame.ICONIFIED
    }

    private fun settle() {
        val least = window.minimumSize
        if (window.extendedState == Frame.NORMAL && (window.width < least.width || window.height < least.height)) {
            window.setSize(maxOf(window.width, least.width), maxOf(window.height, least.height))
        }
        saveBounds()
    }

    private fun saveBounds() {
        remember.stop()
        if (window.isVisible && window.extendedState == Frame.NORMAL) settings.bounds = window.bounds
    }

    @Volatile
    var seen = true
        private set

    private fun report() {
        seen = window.isVisible && window.extendedState and Frame.ICONIFIED == 0
        activity.setWindowVisible(seen)
    }

    private fun colors() = opaqueTop() to UacColors.TextPrimary

    private fun paintFrame() {
        val (background, text) = colors()
        val color = Color(background.toArgb())
        window.background = color
        window.rootPane.background = color
        window.contentPane.background = color
        TitleBar.paint(window, color, Color(text.toArgb()))
    }

    private companion object {
        const val REVEAL_MS = 3_000
    }
}
