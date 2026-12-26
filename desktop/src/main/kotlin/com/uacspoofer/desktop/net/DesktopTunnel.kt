package com.uacspoofer.desktop.net

import android.content.Context
import android.content.Intent
import android.net.ConnectivityManager
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.WString
import com.sun.jna.platform.win32.WinDef.HWND
import com.uacspoofer.desktop.apps.ProgramBypassLink
import com.uacspoofer.desktop.apps.ProgramRouting
import com.uacspoofer.desktop.net.tunnel.EngineBinding
import com.uacspoofer.desktop.net.tunnel.LateTunnel
import com.uacspoofer.desktop.net.tunnel.LocalProbes
import com.uacspoofer.desktop.net.tunnel.NetworkPlace
import com.uacspoofer.desktop.net.tunnel.NetworkRestart
import com.uacspoofer.desktop.net.tunnel.Split
import com.uacspoofer.desktop.net.tunnel.SplitMode
import com.uacspoofer.desktop.net.tunnel.TunnelClient
import com.uacspoofer.desktop.net.tunnel.TunnelPermission
import com.uacspoofer.desktop.net.tunnel.TunnelProblem
import com.uacspoofer.desktop.net.tunnel.TunnelSettings
import com.uacspoofer.desktop.net.tunnel.TunnelTexts
import com.uacspoofer.desktop.net.tunnel.WholeComputer
import com.uacspoofer.desktop.net.tunnel.WholeComputerView
import com.uacspoofer.desktop.net.tunnel.healsItself
import com.uacspoofer.desktop.net.tunnel.waitUpTo
import com.uacspoofer.desktop.net.underlay.Underlay
import com.uacspoofer.desktop.runtime.VpnNetworkState
import com.uacspoofer.desktop.runtime.WakeSignal
import com.uacspoofer.desktop.shell.Win32
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.core.VpnController
import com.uacspoofer.mobile.engine.EngineModeStore
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.platform.LocalPorts
import com.uacspoofer.mobile.settings.AdvancedSettingsStore
import com.uacspoofer.mobile.settings.CONNECTION_MODE_PROXY
import com.uacspoofer.mobile.settings.SettingsBackup
import com.uacspoofer.mobile.ui.DrawerLanguage
import com.uacspoofer.mobile.ui.LanguageStore
import com.uacspoofer.mobile.vpn.TrackerBlocklist
import com.uacspoofer.mobile.vpn.TunPacketFilter
import com.uacspoofer.mobile.vpn.UacVpnService
import com.uacspoofer.mobile.vpn.VpnPauseStore
import java.awt.Frame
import java.io.File
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch

object DesktopTunnel {
    private const val PORT = 18_190
    private const val HELPER = "uac-tunnel.exe"
    private const val BINDING_MS = 2_000L
    private const val AFTER_PAUSE_MS = 2_000L
    private const val NETWORK_WAIT_MS = 5_000L

    private const val LOOK_MS = 1_000L

    private const val FRONT_MS = 15_000

    @Volatile
    var onProxyFailed: (() -> Unit)? = null

    private val front = ProxyFront(
        isBlocked = { host -> TunPacketFilter.isSinkholeEnabled && TrackerBlocklist.isBlocked(host) },
        onError = { error -> AppLogRepository.warning(LogSource.TUN, "[Front] A connection failed", error) },
    )

    private val tunnel = FrontTunnel(
        front = front,
        proxy = SystemProxy,
        wantedPort = PORT,
        onNetwork = { port -> if (port == null) VpnNetworkState.down() else VpnNetworkState.up(port) },
        onProxyFailed = {
            AppLogRepository.error(LogSource.TUN, "[TUN] The Windows proxy setting could not be changed or was lost")
            onProxyFailed?.invoke()
        },
        onWay = { way ->
            this.way = way
            if (way == TrafficWay.PROXY) log("the Windows proxy is used because ${whyNoTunnel()}")
            show()
        },
        log = ::log,
        onProxyKept = { kept ->
            proxyKept = kept
            show()
        },
    )

    @Volatile private var proxyKept = false
    @Volatile private var bypass: ProgramBypassLink? = null
    @Volatile private var client: TunnelClient? = null
    @Volatile private var way = TrafficWay.NONE
    @Volatile private var settings: TunnelSettings? = null
    @Volatile private var permission: TunnelPermission? = null
    @Volatile private var late: LateTunnel? = null
    @Volatile private var routing: ProgramRouting? = null
    @Volatile private var advanced: AdvancedSettingsStore? = null

    private val showing = Any()

    private var announced = false

    init {
        SystemProxy.onLost = tunnel::proxyLost
        SystemProxy.onBack = tunnel::proxyBack
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            ConnectionStateStore.state.collect {
                follow(it)
                late?.connectionChanged(it)
                tunnel.connectionChanged(it == ConnectionState.CONNECTED)
            }
        }
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch { SettingsBackup.revision.drop(1).collect { show() } }
    }

    fun start(context: Context, programs: File) {
        val settings = TunnelSettings(context)
        val advanced = AdvancedSettingsStore(context)
        val program = File(programs, HELPER)
        this.settings = settings
        this.advanced = advanced
        chooseProgramsWith(ProgramRouting(context, always = listOf(program.absolutePath), log = ::log, onFound = tunnel::splitChanged))
        if (System.getProperty("uac.systemProxy") == "off") return log("no tunnel (test option)")
        val client = TunnelClient(
            program = program,
            otherVpn = ::otherVpn,
            log = { line -> log("helper: $line") },
            onTrouble = tunnel::tunnelLost,
            onWake = {
                log("the PC has slept")
                tunnel.woken()
            },
        )
        val permission = TunnelPermission(
            control = client,
            otherVpn = ::otherVpn,
            explain = { explain(context, settings) },
            onChange = {
                show()
                tunnel.refresh()
                late?.look()
            },
            log = ::log,
            wanted = { ConnectionStateStore.state.value.isActive },
        )
        val wish = { settings.wholeComputer && permission.refused == null && advanced.snapshot().connectionMode != CONNECTION_MODE_PROXY }
        val late = LateTunnel(
            active = { ConnectionStateStore.state.value.isActive },
            bound = { Underlay.isBound },
            possible = { wish() && client.ready && !otherVpn() && !VpnPauseStore.isPaused() },
            hold = { if (otherVpn()) null else tunnel.keep() },
            restart = {
                VpnController.stop(context)
                VpnController.start(context)
            },
            log = ::log,
        )
        val own = programs.listFiles().orEmpty().filter { it.extension.equals("exe", true) && it.name != HELPER }.map { it.absolutePath } +
            listOfNotNull(ProcessHandle.current().info().command().orElse(null))
        tunnel.wholeComputer = WholeComputerPart(
            control = client,
            wanted = { settings.wholeComputer && permission.refused == null && Underlay.isBound },
            otherVpn = ::otherVpn,
            udpWay = LocalProbes::udpWay,
            own = { own },
            foreignProxy = LocalProbes::foreignProxy,
            frontWorks = { port -> LocalProbes.frontWorks(port, limitMs = FRONT_MS) },
            onWorked = {
                permission.tunnelWorked()
                show()
            },
            onFailed = permission::tunnelFailed,
            asking = { permission.asking },
            split = { routing?.split() ?: Split() },
        )
        this.client = client
        this.permission = permission
        this.late = late
        fun askLate() = if (otherVpn()) late.forget() else late.ask()
        WholeComputer.onSwitch = { on ->
            log("whole computer switched ${if (on) "on" else "off"}")
            settings.wholeComputer = on
            show()
            tunnel.refresh(tryAgain = on)
            if (on && ConnectionStateStore.state.value.isActive) permission.connecting()
            if (on) askLate() else late.forget()
        }
        WholeComputer.onAskAgain = {
            log("the user wants to try again")
            tunnel.refresh(tryAgain = true)
            permission.retry()
            askLate()
        }
        show()
        val binding = EngineBinding(
            idle = { ConnectionStateStore.state.value.let { it == ConnectionState.DISCONNECTED || it == ConnectionState.ERROR } },
            noTunnel = { tunnel.isIdle },
            wanted = wish,
            otherVpn = ::otherVpn,
            bound = { Underlay.isBound },
            bind = {
                Underlay.bind()
                log("engines are bound to ${underlayText()}")
            },
            release = {
                Underlay.release()
                log("engines are not bound")
            },
            onFailed = { error ->
                log("engines cannot be bound: $error")
                permission.giveUp(TunnelProblem.FAILED)
            },
        )
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            VpnPauseStore.paused.collectLatest { paused ->
                if (paused) return@collectLatest
                delay(AFTER_PAUSE_MS)
                late.look()
            }
        }
        val restart = networkRestart(context)
        WakeSignal.listener = {
            log("the PC has slept, the engine's connections are dead")
            restart.woken()
        }
        Underlay.addListener {
            log("the network has changed: ${underlayText()}")
            tunnel.networkChanged()
            restart.networkChanged()
        }
        binding.settle()
        LocalPorts.beforeEngine = {
            routing?.look(LOOK_MS)
            try {
                binding.engineStarts()
                if (Underlay.isBound && Underlay.current() == null && ConnectionStateStore.state.value.isActive) {
                    val found = waitUpTo(NETWORK_WAIT_MS) { Underlay.current() != null || !ConnectionStateStore.state.value.isActive }
                    log(if (found) "the engine has waited for the network" else "the engine starts without a network")
                }
                restart.engineStarts()
                if (ConnectionStateStore.state.value.isActive) announce()
            } catch (error: Exception) {
                // Without the tunnel the connection still works.
                log("the engine could not be prepared for the tunnel: $error")
            }
        }
        Thread({
            while (true) {
                Thread.sleep(BINDING_MS)
                try {
                    binding.settle()
                    if (permission.blamesOtherVpn) permission.otherVpnGone()
                } catch (error: Exception) {
                    log("the network could not be looked at: $error")
                }
            }
        }, "uac-tunnel-binding").apply { isDaemon = true }.start()
        log("whole computer: ${if (settings.wholeComputer) "on" else "off"}, helper ${if (program.isFile) "there" else "missing"}, engines bound: ${Underlay.isBound}")
    }

    private fun chooseProgramsWith(routing: ProgramRouting) {
        this.routing = routing
        bypass = ProgramBypassLink(
            routing = routing,
            wholeComputer = { settings?.wholeComputer == true && advanced?.state?.value?.connectionMode != CONNECTION_MODE_PROXY },
            oldHelper = ::isOldHelper,
            onChange = ::show,
            send = tunnel::splitChanged,
        ).also { it.connect() }
        routing.look()
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch { advanced?.state?.collect { show() } }
        show()
    }

    private val ConnectionState.isActive get() = this == ConnectionState.CONNECTING || this == ConnectionState.CONNECTED

    private fun follow(state: ConnectionState) {
        if (state.isActive) announce() else synchronized(this) { announced = false }
    }

    @Synchronized
    private fun announce() {
        val settings = settings ?: return
        if (announced || !settings.wholeComputer) return
        if (!Underlay.isBound && !otherVpn()) return
        announced = true
        permission?.connecting()
    }

    private fun networkRestart(context: Context): NetworkRestart {
        val networks = context.getSystemService(ConnectivityManager::class.java)
        val engines = EngineModeStore.get(context)
        val restart = NetworkRestart(
            place = {
                Underlay.current()?.takeIf { Underlay.isBound }?.let { adapter ->
                    (adapter.ipv4 ?: adapter.ipv6)?.let { NetworkPlace(adapter.luid, it, networks?.activeNetwork?.networkHandle ?: 0L) }
                }
            },
            healsItself = { before, now -> healsItself(engines.snapshot(), before, now) },
            hold = tunnel::keep,
            restart = { context.startService(Intent(context, UacVpnService::class.java).setAction(UacVpnService.ACTION_NETWORK_REPLACED)) },
            log = ::log,
            hasNetwork = { networks?.activeNetwork != null },
        )
        CoroutineScope(SupervisorJob() + Dispatchers.Default).launch {
            launch { VpnPauseStore.paused.collect(restart::pauseChanged) }
            ConnectionStateStore.state.collect(restart::connectionChanged)
        }
        return restart
    }

    private fun underlayText() = Underlay.current()?.let { "adapter ${it.index}, type ${it.type}, VPN: ${it.isVpn}" } ?: "nothing, there is no network"

    fun close() {
        val client = client ?: return
        log("the app ends, the helper has to go")
        client.close()
    }

    private fun whyNoTunnel(): String {
        val permission = permission
        val problem = permission?.problem
        return when {
            permission == null -> "the tunnel is not set up"
            settings?.wholeComputer == false -> "the user has switched the whole computer off"
            problem != null -> "there is no tunnel: $problem"
            permission.asking -> "Windows has not been answered yet"
            !Underlay.isBound -> "the engines are not bound"
            client?.ready == true -> "the tunnel is not built yet or has not shown that it works"
            else -> "the helper is not ready"
        }
    }

    private fun otherVpn(): Boolean = Underlay.current()?.isVpn == true

    private fun explain(context: Context, settings: TunnelSettings) {
        if (settings.explained) return
        val persian = LanguageStore.get(context).snapshot() != DrawerLanguage.ENGLISH
        val direction = if (persian) MB_RIGHT or MB_RTLREADING else 0
        val flags = MB_ICONINFORMATION or MB_SETFOREGROUND or MB_TOPMOST or direction
        Win32.user.MessageBoxW(appWindow(), WString(TunnelTexts(persian).explanation), WString(Win32.APP_NAME), flags)
        settings.explained = true
    }

    private fun appWindow(): HWND? = try {
        java.awt.Window.getWindows()
            .firstOrNull { it is Frame && it.isShowing && it.extendedState and Frame.ICONIFIED == 0 }
            ?.let { HWND(Pointer(Native.getWindowID(it))) }
    } catch (error: Exception) {
        log("the app's window was not found: $error")
        null
    }

    private fun isOldHelper() = client?.let { it.ready && !it.splits } == true

    private fun show() = synchronized(showing) {
        val settings = settings ?: return
        bypass?.show(way, proxyKept)
        val permission = permission ?: return
        val mode = if (isOldHelper()) SplitMode.ALL else routing?.effectiveMode ?: SplitMode.ALL
        val problem = permission.problem
        val building = way == TrafficWay.PROXY && problem == null && Underlay.isBound && client?.ready == true
        WholeComputer.view = WholeComputerView(settings.wholeComputer, way, problem, permission.asking, building, mode)
    }

    private fun log(line: String) = AppLogRepository.info(LogSource.TUN, "[TUN] $line")

    fun open(session: String): AutoCloseable = tunnel.open(holds = session.endsWith("Kill Switch")).also {
        AppLogRepository.info(LogSource.TUN, "[Front] 127.0.0.1:${front.port} open for \"$session\"")
    }

    internal val isRelaying: Boolean get() = tunnel.isRelaying

    internal fun relay(socksPort: Int): Boolean = tunnel.relay(socksPort)

    internal fun stopRelay() = tunnel.stopRelay()

    internal fun stats(): LongArray = tunnel.stats()

    private const val MB_ICONINFORMATION = 0x40
    private const val MB_SETFOREGROUND = 0x10000
    private const val MB_TOPMOST = 0x40000
    private const val MB_RIGHT = 0x80000
    private const val MB_RTLREADING = 0x100000
}
