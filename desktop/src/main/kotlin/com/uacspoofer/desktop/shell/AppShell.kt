package com.uacspoofer.desktop.shell

import android.app.Application
import android.content.Context
import android.util.Log
import com.uacspoofer.desktop.net.DesktopTunnel
import com.uacspoofer.desktop.net.SystemProxy
import com.uacspoofer.desktop.runtime.DesktopNotification
import com.uacspoofer.desktop.runtime.DesktopRuntime
import com.uacspoofer.desktop.runtime.PreferencesFile
import com.uacspoofer.desktop.ui.ToastCenter
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.core.VpnController
import com.uacspoofer.mobile.settings.NetworkGuardStore
import com.uacspoofer.mobile.ui.DrawerLanguage
import com.uacspoofer.mobile.ui.LanguageStore
import com.uacspoofer.mobile.ui.MainActivity
import com.uacspoofer.mobile.vpn.VpnPauseStore
import java.awt.EventQueue
import java.io.File
import java.util.Timer
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.schedule
import kotlin.concurrent.thread
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.launch

internal class AppShell(private val message: (text: String, error: Boolean) -> Unit = Win32::message) {
    private val crashed = AtomicBoolean()
    private val proxyMessageOpen = AtomicBoolean()

    @Volatile private var instance: SingleInstance? = null
    @Volatile private var context: Context? = null
    @Volatile private var tray: TrayIcon? = null
    @Volatile private var window: AppWindow? = null
    private var activity: MainActivity? = null

    @Volatile private var dataDir: File? = null
    @Volatile private var restart: CrashRestart? = null
    private val timer by lazy { Timer("tray-messages", true) }
    private val trayMessages = TrayMessages(
        hidden = { window?.seen == false && trayWorks },
        balloon = { title, text -> tray?.balloon(title, text) },
        inWindow = { ToastCenter.showInWindow(it) },
        later = { delayMs, task -> timer.schedule(delayMs) { task() } },
    )

    private val exit = ExitSequence(
        isConnected = { state != ConnectionState.DISCONNECTED || blocking },
        disconnect = { context?.let(VpnController::stop) },
        flush = { DesktopRuntime.flush() },
        stop = {
            tray?.remove()
            DesktopRuntime.stop(closeLog = false)
        },
        closeProxy = { SystemProxy.close(); DesktopTunnel.close() },
        halt = { Runtime.getRuntime().halt(it) },
    )

    private val state get() = ConnectionStateStore.state.value
    private val blocking get() = NetworkGuardStore.blocking.value
    private val trayWorks get() = tray?.works == true

    fun run() {
        Thread.setDefaultUncaughtExceptionHandler { _, error -> onCrash(error) }
        val folders = AppFolders.find()
        dataDir = folders.data
        instance = SingleInstance.acquire(folders.data, onShow = ::onSecondStart) ?: return
        restart = CrashRestart(
            dataDir = folders.data,
            program = ProcessHandle.current().info().command().orElse(null)?.let(::File),
            properties = CrashRestart.ownProperties(),
        )
        PreferencesFile.onSaveFailed = { ToastCenter.show(texts().settingsNotSaved, SETTINGS_MESSAGE_MS) }
        if (folders.noEngines) {
            message(ShellTexts.ENGINES_MISSING, true)
            Runtime.getRuntime().halt(1)
        }
        Runtime.getRuntime().addShutdownHook(Thread(exit::saveNow, "uac-shutdown"))
        SystemProxy.start(folders.programs)
        val app = DesktopRuntime.startApp(folders.data, folders.programs)
        context = app
        DesktopTunnel.start(app, folders.programs)
        EventQueue.invokeLater { openWindow(app as Application) }
        val missing = folders.missing()
        if (missing.isNotEmpty()) {
            Log.w(TAG, "Missing programs: $missing")
            // The other engines still work, so this is only a warning.
            message(ShellTexts.someMissing(missing), false)
        }
    }

    private fun openWindow(app: Application) {
        val settings = ShellSettings(app.getSharedPreferences(ShellSettings.FILE, Context.MODE_PRIVATE))
        val activity = MainActivity().apply { attach(app) }
        this.activity = activity
        val window = AppWindow(
            activity = activity,
            settings = settings,
            onUserClose = { close(ClosePolicy.forWindow(state, blocking, trayWorks), settings) },
            onCloseApp = { close(ClosePolicy.forAppButton(state, blocking, trayWorks), settings) },
        )
        this.window = window
        window.open()
        activity.start()
        startTray(app)
        DesktopRuntime.onCloseRequested = ::leave
        DesktopTunnel.onProxyFailed = ::onProxyFailed
        if (runCatching { restart?.shouldConnect() }.getOrNull() == true) {
            Log.i(TAG, "Connecting again after a crash")
            activity.beginConnect()
        }
    }

    private fun close(action: CloseAction, settings: ShellSettings) {
        when (action) {
            CloseAction.EXIT -> leave()
            CloseAction.MINIMIZE -> window?.minimize()
            CloseAction.HIDE_TO_TRAY -> {
                window?.hide()
                if (settings.takeTrayHint()) texts().let { tray?.balloon(it.stillRunningTitle, it.stillRunning) }
            }
        }
    }

    private fun startTray(app: Context) {
        val notification = MutableStateFlow<DesktopNotification?>(null)
        val language = LanguageStore.get(app).language
        val icon = TrayIcon(
            first = trayView(state, VpnPauseStore.isPaused(), null, language.value),
            onCommand = { command -> EventQueue.invokeLater { onTray(command) } },
            onSessionEnd = {
                exit.saveNow()
                thread(name = "session-end", isDaemon = true) {
                    Thread.sleep(SESSION_END_MS)
                    Runtime.getRuntime().halt(0)
                }
            },
            onFailure = { error ->
                Thread.getDefaultUncaughtExceptionHandler().uncaughtException(Thread.currentThread(), error)
            },
        )
        tray = icon
        DesktopRuntime.notifications = { notification.value = it }
        ToastCenter.whileHidden = { trayMessages.toast(Win32.APP_NAME, it) }
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main)
        scope.launch {
            combine(ConnectionStateStore.state, VpnPauseStore.paused, notification, language, ::trayView)
                .collect { icon.update(it) }
        }
        scope.launch {
            ConnectionStateStore.state.collect { now ->
                texts().let {
                    trayMessages.state(
                        now,
                        lost = it.connectionLostTitle to it.connectionLost,
                        failed = it.connectFailedTitle to it.connectFailed,
                    )
                }
            }
        }
    }

    private fun onTray(command: TrayCommand) {
        if (exit.running) return
        when (command) {
            TrayCommand.OPEN -> window?.show()
            TrayCommand.CONNECT -> activity?.beginConnect()
            TrayCommand.DISCONNECT -> activity?.beginDisconnect()
            TrayCommand.PAUSE -> context?.let(VpnController::togglePause)
            TrayCommand.EXIT -> leave()
        }
    }

    private fun onProxyFailed() {
        if (exit.running) return
        EventQueue.invokeLater {
            activity?.beginDisconnect()
            window?.show()
        }
        if (!proxyMessageOpen.compareAndSet(false, true)) return
        thread(name = "proxy-message", isDaemon = true) {
            try {
                message(texts().proxyFailed, false)
            } finally {
                proxyMessageOpen.set(false)
            }
        }
    }

    private fun onSecondStart(): Boolean {
        if (exit.running) return false
        EventQueue.invokeLater { window?.show() }
        return true
    }

    private fun leave() {
        if (exit.running) return
        window?.hide()
        exit.start()
    }

    private fun onCrash(error: Throwable) {
        if (!crashed.compareAndSet(false, true)) return
        // Read before anything below changes it.
        val wasOn = (state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING) && !exit.running
        // Whatever happens below, no dead window may stay.
        thread(name = "crash-end", isDaemon = true) {
            Thread.sleep(CRASH_MESSAGE_MS)
            Runtime.getRuntime().halt(1)
        }
        thread(name = "crash", isDaemon = true) {
            runCatching { Log.e(TAG, "Crash", error) }
            runCatching { exit.saveNow() }
            runCatching { window?.let { Win32.user.ShowWindowAsync(TitleBar.handle(it.window), SW_HIDE) } }
            runCatching { tray?.remove() }
            // From here on the app can be started again.
            runCatching { instance?.close() }
            val again = window != null && runCatching { restart?.attempt(wasOn) }
                .onFailure { Log.e(TAG, "No restart after the crash", it) }.getOrNull() == true
            if (!again) {
                runCatching { message(if (window == null) ShellTexts.startFailed(error, dataDir) else ShellTexts.CRASHED, true) }
            }
            Runtime.getRuntime().halt(1)
        }.join()
    }

    private fun texts() = ShellTexts(context?.let { LanguageStore.get(it).snapshot() } != DrawerLanguage.ENGLISH)

    companion object {
        private const val TAG = "Shell"
        private const val SW_HIDE = 0
        private const val SESSION_END_MS = 300L
        private const val CRASH_MESSAGE_MS = 60_000L
        private const val SETTINGS_MESSAGE_MS = 6_000L

        internal fun trayView(
            state: ConnectionState,
            paused: Boolean,
            note: DesktopNotification?,
            language: DrawerLanguage,
        ): TrayView {
            val persian = language == DrawerLanguage.PERSIAN
            val texts = ShellTexts(persian)
            val (text, command) = when (state) {
                ConnectionState.CONNECTING, ConnectionState.CONNECTED -> texts.disconnect to TrayCommand.DISCONNECT
                ConnectionState.DISCONNECTING -> texts.disconnecting to null
                ConnectionState.DISCONNECTED, ConnectionState.ERROR -> texts.connect to TrayCommand.CONNECT
            }
            val detail = when {
                state == ConnectionState.DISCONNECTING -> texts.disconnecting
                note != null -> listOf(note.title, note.text).filter { it.isNotBlank() }.joinToString("\n")
                else -> texts.notConnected
            }
            return TrayView(
                connected = state == ConnectionState.CONNECTED && !paused,
                tooltip = "${Win32.APP_NAME}\n$detail",
                open = texts.open,
                toggleText = text,
                toggle = command,
                pause = (if (paused) texts.resume else texts.pause).takeIf { state == ConnectionState.CONNECTED },
                exit = texts.exit,
                rightToLeft = persian,
            )
        }
    }
}
