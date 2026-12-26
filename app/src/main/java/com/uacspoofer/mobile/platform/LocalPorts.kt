package com.uacspoofer.mobile.platform

import android.content.Context
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.ui.DrawerLanguage
import com.uacspoofer.mobile.ui.LanguageStore
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket

internal object LocalPorts {
    private const val CLOSING_MS = 2_000L
    private const val POLL_MS = 100L
    private const val CONNECT_MS = 300

    private const val CHOICE_MS = 1_500L
    private val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    private class Choice(val userPort: Int?, val ports: Map<Int, Int>)

    @Volatile private var choice = Choice(null, emptyMap())

    fun prepare(context: Context, userPort: Int?, vararg usual: Int) = prepare(persian(context), userPort, usual)

    fun prepare(persian: Boolean, userPort: Int?, usual: IntArray, free: (Int) -> Boolean = ::isFree) {
        if (userPort != null) busyError(persian, userPort, free)?.let { throw it }
        val before = choice.ports
        val ports = chooseLocalPorts(usual, userPort, before, LocalPortBudget(CHOICE_MS), free)
        for ((port, chosen) in ports) {
            if (chosen == port || chosen == userPort || chosen == before[port]) continue
            runCatching { AppLogRepository.warning(LogSource.SERVICE, "Port $port is taken; $chosen is used instead") }
        }
        choice = Choice(userPort, ports)
    }

    fun of(usual: Int): Int = choice.ports[usual] ?: usual

    fun leftUserPort(port: Int): Boolean = choice.userPort.let { it != null && it != port }

    fun userPortError(context: Context): LocalPortBusyException? =
        choice.userPort?.let { busyError(persian(context), it, ::isFree) }

    fun checked(fixed: Int, session: Int): Int {
        val now = choice
        val replaced = now.ports.any { (usual, chosen) -> chosen == session && chosen != usual && chosen != now.userPort }
        return if (replaced) session else fixed
    }

    fun isFree(port: Int): Boolean = try {
        ServerSocket(port, 1, LOOPBACK).close()
        DatagramSocket(InetSocketAddress(LOOPBACK, port)).close()
        !portAnswers { Socket().use { it.connect(InetSocketAddress(LOOPBACK, port), CONNECT_MS) } }
    } catch (_: IOException) {
        false
    } catch (_: IllegalArgumentException) {
        false
    } catch (_: RuntimeException) {
        true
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
        "پورت $port در دست برنامهٔ دیگری است. لطفاً آن برنامه را ببندید یا در تنظیمات پورت دیگری انتخاب کنید."
    } else {
        "Port $port is taken by another app. Close that app or choose another port in the settings."
    }

    private fun persian(context: Context): Boolean =
        runCatching { LanguageStore.get(context).snapshot() == DrawerLanguage.PERSIAN }.getOrDefault(false)
}

internal class LocalPortBusyException(message: String) : IllegalStateException(message)
