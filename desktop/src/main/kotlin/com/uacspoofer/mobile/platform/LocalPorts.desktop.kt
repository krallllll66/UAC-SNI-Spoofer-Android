package com.uacspoofer.mobile.platform

import android.content.Context
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.ui.DrawerLanguage
import com.uacspoofer.mobile.ui.LanguageStore
import java.io.IOException
import java.net.ConnectException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

internal object LocalPorts {
    private const val STEP = 100
    private const val STEPS = 20
    private const val ANY_TRIES = 200

    private const val CLOSING_MS = 2_000L
    private const val POLL_MS = 100L
    private const val CONNECT_MS = 300
    private val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    private class Choice(val userPort: Int?, val ports: Map<Int, Int>)

    @Volatile private var choice = Choice(null, emptyMap())

    @Volatile
    var beforeEngine: () -> Unit = {}

    fun prepare(context: Context, userPort: Int?, vararg usual: Int) = prepare(persian(context), userPort, usual)

    fun prepare(persian: Boolean, userPort: Int?, usual: IntArray, free: (Int) -> Boolean = ::isFree) {
        beforeEngine()
        if (userPort != null) busyError(persian, userPort, free)?.let { throw it }
        val ports = LinkedHashMap<Int, Int>()
        if (userPort != null && usual.isNotEmpty()) ports[usual.first()] = userPort
        for (port in usual) {
            if (port in ports) continue
            val avoided = usual.toSet() + ports.values + listOfNotNull(userPort)
            ports[port] = if (port != userPort && free(port)) port else {
                replacement(port, avoided, free).also {
                    AppLogRepository.warning(LogSource.SERVICE, "Port $port is taken; $it is used instead")
                }
            }
        }
        choice = Choice(userPort, ports)
    }

    fun of(usual: Int): Int = choice.ports[usual] ?: usual

    fun leftUserPort(port: Int): Boolean = choice.userPort.let { it != null && it != port }

    fun userPortError(context: Context): LocalPortBusyException? =
        choice.userPort?.let { busyError(persian(context), it, ::isFree) }

    fun checked(@Suppress("UNUSED_PARAMETER") fixed: Int, session: Int): Int = session

    fun isFree(port: Int): Boolean = try {
        ServerSocket(port, 1, LOOPBACK).close()
        DatagramSocket(InetSocketAddress(LOOPBACK, port)).close()
        !answers(port)
    } catch (_: IOException) {
        false
    }

    private fun answers(port: Int): Boolean = try {
        Socket().use { it.connect(InetSocketAddress(LOOPBACK, port), CONNECT_MS) }
        true
    } catch (_: ConnectException) {
        false
    }

    private fun replacement(usual: Int, avoided: Set<Int>, free: (Int) -> Boolean): Int {
        val near = (1..STEPS).asSequence().map { usual + it * STEP }.filter { it <= 65_535 }
        val any = generateSequence { (20_000..60_000).random() }.take(ANY_TRIES)
        return (near + any).firstOrNull { it !in avoided && free(it) }
            ?: throw IOException("No free local port found in place of $usual")
    }

    private fun busyError(persian: Boolean, port: Int, free: (Int) -> Boolean): LocalPortBusyException? {
        val deadline = System.nanoTime() + CLOSING_MS * 1_000_000
        while (!free(port)) {
            if (System.nanoTime() >= deadline) return LocalPortBusyException(busyMessage(persian, port))
            Thread.sleep(POLL_MS)
        }
        return null
    }

    private fun busyMessage(persian: Boolean, port: Int): String = if (persian) {
        "پورت $port در دست برنامهٔ دیگری یا خود ویندوز است. آن برنامه را ببندید یا در تنظیمات پورت دیگری انتخاب کنید."
    } else {
        "Port $port is taken by another program or by Windows. Close that program or choose another port in the settings."
    }

    private fun persian(context: Context): Boolean =
        LanguageStore.get(context).snapshot() == DrawerLanguage.PERSIAN
}

internal class LocalPortBusyException(message: String) : IllegalStateException(message)
