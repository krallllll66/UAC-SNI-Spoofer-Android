package com.uacspoofer.desktop.net

import com.uacspoofer.desktop.net.tunnel.CheckResult
import com.uacspoofer.desktop.net.tunnel.Split
import com.uacspoofer.desktop.net.tunnel.TunnelControl
import com.uacspoofer.desktop.net.tunnel.TunnelOrder
import com.uacspoofer.desktop.net.tunnel.TunnelProblem
import com.uacspoofer.desktop.net.tunnel.TunnelResult
import com.uacspoofer.desktop.net.tunnel.UdpWay
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ScheduledThreadPoolExecutor
import java.util.concurrent.TimeUnit

internal interface ProxySwitch {
    fun on(port: Int): Boolean
    fun off(): Boolean
}

internal enum class TrafficWay { NONE, TUNNEL, PROXY }

internal class WholeComputerPart(
    val control: TunnelControl,
    val wanted: () -> Boolean,
    val otherVpn: () -> Boolean,
    val udpWay: (Int) -> UdpWay,
    val own: () -> List<String>,
    val foreignProxy: () -> Boolean,
    val frontWorks: (Int) -> Boolean,
    val onWorked: () -> Unit,
    val onFailed: (TunnelProblem, Boolean) -> Unit,
    val recheckMs: Long = 30_000,
    val wakeMs: Long = 10_000,
    val changeMs: Long = 2_500,
    val slowMs: Long = 3_000,
    val asking: () -> Boolean = { false },
    val answerMs: Long = 20_000,
    val bridgeMs: Long = 3_000,
    val split: () -> Split = { Split() },
    val splitMs: Long = 500,
)

internal class FrontTunnel(
    private val front: ProxyFront,
    private val proxy: ProxySwitch,
    private val wantedPort: Int,
    private val onNetwork: (Int?) -> Unit,
    private val onProxyFailed: () -> Unit,
    private val onWay: (TrafficWay) -> Unit = {},
    private val log: (String) -> Unit = {},
    private val onProxyKept: (Boolean) -> Unit = {},
) : AutoCloseable {
    private inner class Interface(val holds: Boolean) : AutoCloseable {
        override fun close() = synchronized(lock) {
            if (!interfaces.remove(this)) return
            if (interfaces.isEmpty()) {
                enginePort = 0
                clearAbandoned()
                front.detach(hold = false)
                onNetwork(null)
            }
            settle()
        }
    }

    private class Wish(
        val capture: Boolean,
        val port: Int,
        val enginePort: Int,
        val round: Int,
        val connected: Boolean,
        val part: WholeComputerPart?,
    )

    private val lock = Any()
    private val interfaces = mutableSetOf<Interface>()
    private var enginePort = 0

    private var round = 0
    private var connected = false
    private var captured = false

    private var abandoned = false

    private var attempt = 0

    private var splitDue: Long? = null

    @Volatile
    var wholeComputer: WholeComputerPart? = null

    private val worker = ScheduledThreadPoolExecutor(1) { Thread(it, "uac-proxy").apply { isDaemon = true } }
        .apply { executeExistingDelayedTasksAfterShutdownPolicy = false }

    // From here on only the worker's.
    private var applied = 0

    private var leadsHere = false
    private var proxyKept = false
    private var way = TrafficWay.NONE
    private var order: TunnelOrder? = null
    private var held = false
    private var checkedRound = UNCHECKED
    private var askedRound = 0
    private var udp = UdpWay.OFF
    private var keepsProxy: Boolean? = null
    private var stepsAside = 0

    private var failedRounds = 0

    private var answerBy = 0L

    private var gaveUp = false

    val isRelaying: Boolean get() = synchronized(lock) { enginePort != 0 } && front.isOpen

    val isIdle: Boolean get() = synchronized(lock) { interfaces.isEmpty() }

    fun open(holds: Boolean): AutoCloseable = synchronized(lock) {
        if (interfaces.isEmpty()) {
            front.open(wantedPort)
            front.detach(hold = true)
        }
        Interface(holds).also {
            interfaces += it
            onNetwork(front.port)
            settle()
        }
    }

    fun keep(): AutoCloseable? = synchronized(lock) {
        if (captured) Interface(holds = false).also { interfaces += it } else null
    }

    fun connectionChanged(connected: Boolean) = synchronized(lock) {
        this.connected = connected
        settle()
    }

    fun relay(socksPort: Int): Boolean = synchronized(lock) {
        if (interfaces.isEmpty()) return false
        val before = front.port
        if (front.open(if (before == 0) wantedPort else before) != before) onNetwork(front.port)
        front.attach(socksPort)
        enginePort = socksPort
        round++
        settle()
        true
    }

    fun stopRelay() = synchronized(lock) {
        if (enginePort == 0) return
        enginePort = 0
        front.detach(hold = true)
        settle()
    }

    fun stats(): LongArray = front.stats()

    fun refresh(tryAgain: Boolean = false) = synchronized(lock) {
        if (tryAgain) clearAbandoned()
        settle()
    }

    fun splitChanged() = synchronized(lock) {
        if (splitDue != null) return
        val wait = wholeComputer?.splitMs ?: return
        splitDue = System.nanoTime() + wait * 1_000_000
        later(wait) { if (!sendSplit()) follow() }
    }

    private fun clearAbandoned() {
        abandoned = false
        attempt++
    }

    fun tunnelLost(problem: TunnelProblem) = onWorker {
        if (order != null) abandon(problem)
        follow()
    }

    fun woken() {
        checkAgain(wholeComputer?.wakeMs ?: return)
    }

    fun networkChanged() {
        checkAgain(wholeComputer?.changeMs ?: return)
    }

    fun proxyLost() = onWorker {
        leadsHere = false
        tellProxyKept(way)
        if (applied != 0 && way == TrafficWay.TUNNEL) log("another program has taken the Windows proxy setting, the tunnel stays")
        if (applied == 0 || way != TrafficWay.PROXY) return@onWorker
        if (order != null) {
            applied = UNKNOWN
            return@onWorker
        }
        log("the Windows proxy setting no longer leads here")
        onProxyFailed()
    }

    fun proxyBack() = onWorker {
        if (applied <= 0) return@onWorker
        leadsHere = true
        tellProxyKept(way)
    }

    private fun settle() {
        captured = interfaces.isNotEmpty() && (captured || connected || interfaces.any { it.holds })
        onWorker(::follow)
    }

    private fun onWorker(task: () -> Unit) {
        try {
            worker.execute { guarded(task) }
        } catch (_: RejectedExecutionException) {
            // Closed.
        }
    }

    private fun guarded(task: () -> Unit) {
        try {
            task()
        } catch (error: Throwable) {
            if (worker.isShutdown) return
            if (gaveUp) return
            log("unexpected fault: ${error.stackTraceToString()}")
            try {
                if (!synchronized(lock) { abandoned }) abandon(TunnelProblem.FAILED)
                follow()
            } catch (again: Throwable) {
                gaveUp = true
                log("the proxy way fails as well: ${again.stackTraceToString()}")
                onProxyFailed()
            }
        }
    }

    private fun checkAgain(afterMs: Long) = later(afterMs) {
        if (checkedRound != UNCHECKED) checkedRound = CHECK_AGAIN
        follow()
    }

    private fun later(afterMs: Long, task: () -> Unit) {
        try {
            worker.schedule({ guarded(task) }, afterMs, TimeUnit.MILLISECONDS)
        } catch (_: RejectedExecutionException) {
            // Closed.
        }
    }

    private fun follow() {
        val wish = synchronized(lock) {
            val part = wholeComputer?.takeIf { !abandoned && it.wanted() && it.control.ready }
            Wish(captured, front.port, enginePort, round, connected, part)
        }
        if (!wish.capture) {
            gaveUp = false
            endTunnel()
            changeProxy(0)
            keepsProxy = null
            stepsAside = 0
            answerBy = 0
            return changeWay(TrafficWay.NONE)
        }
        if (keepsProxy == null) keepsProxy = wholeComputer?.foreignProxy?.invoke() ?: false
        if (wish.part != null) {
            if (keepsProxy == true && order == null) bridgeBare(wish.port)
            if (carry(wish.part, wish)) {
                if (checkedRound == UNCHECKED) return
                changeProxy(if (keepsProxy == true) wish.port else 0)
                return changeWay(TrafficWay.TUNNEL)
            }
            if (outdated(wish.part) || !synchronized(lock) { abandoned }) return
        }
        // First the new way, then the old one goes.
        changeProxy(wish.port)
        endTunnel()
        changeWay(TrafficWay.PROXY)
    }

    private fun splitOf(part: WholeComputerPart) = if (part.control.splits) part.split().normalised() else Split()

    private fun obeys(part: WholeComputerPart, ask: (cancelled: () -> Boolean) -> Boolean): Boolean {
        var over = false
        if (ask { over = over || outdated(part); over }) return true
        if (!over) return abandon(TunnelProblem.LOST)
        endTunnel()
        return false
    }

    private fun sendSplit(): Boolean {
        synchronized(lock) {
            val due = splitDue ?: return true
            if (System.nanoTime() - due < 0) return true
            splitDue = null
        }
        val part = wholeComputer ?: return true
        val before = order ?: return true
        if (outdated(part) || !part.control.ready) return true
        val next = before.copy(split = splitOf(part))
        if (next == before) return true
        log("other programs: ${next.split.mode.word}, ${next.split.apps.size}")
        if (!obeys(part) { over -> if (held) part.control.hold(next.split, over) else part.control.flow(next, over) }) return false
        order = next
        return true
    }

    private fun outdated(part: WholeComputerPart) = !part.wanted() || synchronized(lock) { !captured }

    private fun carry(part: WholeComputerPart, wish: Wish): Boolean {
        val control = part.control
        val hasEngine = wish.enginePort != 0
        if (hasEngine && askedRound != wish.round) {
            udp = part.udpWay(wish.enginePort)
            askedRound = wish.round
        }
        val next = TunnelOrder(wish.port, udp, part.own(), splitOf(part))
        val before = order
        // Another choice of programs alone is no new tunnel.
        val onlySplit = before != null && before != next && before.copy(split = next.split) == next
        if (onlySplit && !(held && hasEngine)) splitChanged()
        if (before == null && part.otherVpn()) return abandon(TunnelProblem.OTHER_VPN)
        if (before == null || (hasEngine && !held && before != next && !onlySplit)) {
            log("starting the tunnel: port ${next.socksPort}, datagrams ${next.udp.word}, engine ${if (hasEngine) "there" else "not there"}")
            val began = System.nanoTime()
            var waits = way == TrafficWay.NONE && keepsProxy != true
            order = next
            val result = control.start(next) {
                val over = outdated(part)
                if (waits && !over && System.nanoTime() - began >= part.bridgeMs * 1_000_000) {
                    waits = false
                    log("the tunnel takes long")
                    bridgeBare(wish.port)
                }
                over
            }
            when (result) {
                TunnelResult.Up -> log("tunnel up after ${(System.nanoTime() - began) / 1_000_000} ms")
                TunnelResult.Cancelled -> {
                    endTunnel()
                    return false
                }
                is TunnelResult.Failed -> return abandon(result.problem)
            }
        }
        if (!hasEngine) {
            if (!held && !obeys(part) { over -> control.hold(cancelled = over) }) return false
            held = true
            return true
        }
        if (held) {
            if (!obeys(part) { over -> control.flow(next, over) }) return false
            order = next
            held = false
        }
        return !wish.connected || checkedRound == wish.round || passes(part, wish)
    }

    private fun passes(part: WholeComputerPart, wish: Wish): Boolean {
        judge(part, wish, CHECK_SECONDS)?.let { return it }
        if (checkedRound == UNCHECKED) bridgeBare(wish.port)
        val began = System.nanoTime()
        val works = part.frontWorks(wish.port)
        val ms = (System.nanoTime() - began) / 1_000_000
        log(if (works) "without the tunnel a page came after $ms ms" else "without the tunnel no page came either, $ms ms")
        if (!works && checkedRound != UNCHECKED) {
            // It worked before, so this is not the tunnel's fault.
            log("the tunnel stays")
            checkAgain(part.recheckMs)
            return true
        }
        judge(part, wish, LONG_CHECK_SECONDS)?.let { return it }
        if (checkedRound != UNCHECKED && failedRounds++ == 0) {
            log("the tunnel has worked before and gets a second check")
            checkAgain(part.recheckMs)
            return true
        }
        if (works && ms <= part.slowMs) return abandon(TunnelProblem.NO_TRAFFIC)
        return stepAside(part)
    }

    private fun judge(part: WholeComputerPart, wish: Wish, seconds: Int): Boolean? {
        val changed = { synchronized(lock) { round != wish.round || enginePort != wish.enginePort || !connected } }
        val began = System.nanoTime()
        var lost = false
        val result = part.control.check(seconds) {
            if (!lost) lost = !sendSplit()
            lost || outdated(part) || changed()
        }
        if (lost) return false
        val ms = (System.nanoTime() - began) / 1_000_000
        if (result == CheckResult.GOOD) {
            log("self-check passed after $ms ms")
            checkedRound = wish.round
            stepsAside = 0
            failedRounds = 0
            part.onWorked()
            return true
        }
        if (outdated(part)) return false
        if (changed()) return true
        log("self-check failed after $ms ms: $result")
        if (part.otherVpn()) return abandon(TunnelProblem.OTHER_VPN)
        if (result == CheckResult.ELSEWHERE) return abandon(TunnelProblem.NO_TRAFFIC)
        return null
    }

    private fun stepAside(part: WholeComputerPart): Boolean {
        val wait = part.recheckMs shl stepsAside.coerceAtMost(MAX_DOUBLINGS)
        stepsAside++
        abandon(TunnelProblem.NO_TRAFFIC, counts = false)
        log("the engine is slow, next attempt in ${wait / 1_000} s")
        val mine = synchronized(lock) { attempt }
        later(wait) {
            val meant = synchronized(lock) { (abandoned && attempt == mine).also { if (it) clearAbandoned() } }
            if (meant) follow()
        }
        return false
    }

    private fun abandon(problem: TunnelProblem, counts: Boolean = true): Boolean {
        log("no tunnel for ${if (counts) "this connection" else "now"}: $problem")
        synchronized(lock) { abandoned = true }
        wholeComputer?.onFailed?.invoke(problem, counts)
        return false
    }

    private fun endTunnel() {
        if (order == null) return
        order = null
        held = false
        checkedRound = UNCHECKED
        failedRounds = 0
        wholeComputer?.control?.stop()
        log("tunnel taken away")
    }

    private fun changeProxy(wanted: Int) {
        if (wanted == applied) return
        applied = UNKNOWN
        val done = if (wanted == 0) proxy.off() else proxy.on(wanted)
        leadsHere = done && wanted != 0
        val part = wholeComputer
        if (!done && wanted != 0 && part?.asking?.invoke() == true) {
            val now = System.nanoTime()
            if (answerBy == 0L) {
                answerBy = now + part.answerMs * 1_000_000
                // Nobody else comes back here while the question is open.
                later(part.answerMs + 50, ::follow)
            }
            if (now - answerBy < 0) {
                log("Windows did not take the proxy setting, waiting for the answer about the tunnel")
                return
            }
            log("Windows did not take the proxy setting and the question about the tunnel is still open")
        }
        if (done) answerBy = 0
        applied = wanted
        if (!done && wanted != 0) onProxyFailed()
    }

    private fun bridgeBare(port: Int) {
        if (way != TrafficWay.PROXY && bridge(port)) changeWay(TrafficWay.PROXY)
    }

    private fun bridge(port: Int): Boolean {
        if (applied == port) return true
        applied = UNKNOWN
        leadsHere = proxy.on(port)
        if (leadsHere) {
            applied = port
            return true
        }
        log("Windows did not take the proxy setting, now only the tunnel can help")
        proxy.off()
        applied = 0
        return false
    }

    private fun tellProxyKept(way: TrafficWay) {
        val kept = way == TrafficWay.TUNNEL && leadsHere
        if (kept == proxyKept) return
        proxyKept = kept
        if (kept) log("the Windows proxy setting stays here behind the tunnel")
        onProxyKept(kept)
    }

    private fun changeWay(next: TrafficWay) {
        tellProxyKept(next)
        if (next == way) return
        way = next
        log("way of the programs: ${next.name.lowercase()}")
        onWay(next)
    }

    override fun close() {
        worker.shutdownNow()
    }

    private companion object {
        const val UNCHECKED = -1

        const val CHECK_AGAIN = -2

        const val UNKNOWN = -1

        const val CHECK_SECONDS = 6
        const val LONG_CHECK_SECONDS = 15

        const val MAX_DOUBLINGS = 4
    }
}
