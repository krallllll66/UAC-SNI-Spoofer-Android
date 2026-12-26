package com.uacspoofer.desktop.runtime

import android.app.Application
import android.app.Notification
import android.app.Service
import android.content.ComponentName
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.util.Log

class ServiceHost internal constructor(private val application: Application) {
    private class Binding(val intent: Intent) {
        var binder: IBinder? = null
        var answered = false
        var boundToService = false
    }

    private class Client(val connection: ServiceConnection, val binding: Binding, val keepsAlive: Boolean)

    private inner class Record(val name: ComponentName, val type: Class<out Service>) {
        var service: Service? = null
        var startRequested = false
        var lastStartId = 0
        val bindings = mutableListOf<Binding>()
        val clients = mutableListOf<Client>()
        val token = Token(this@ServiceHost, name)
    }

    class Token internal constructor(private val host: ServiceHost, private val name: ComponentName) {
        private val foreground = mutableSetOf<Int>()
        private var ended = false

        fun stop(startId: Int): Boolean = host.stopSelf(name, this, startId)

        fun startForeground(id: Int, notification: Notification) {
            synchronized(foreground) {
                if (ended) return
                foreground += id
            }
            DesktopRuntime.publish(DesktopNotification(id, notification.title, notification.text))
        }

        fun stopForeground() = takeForeground().forEach(DesktopRuntime::withdraw)

        internal fun end() {
            synchronized(foreground) { ended = true }
            stopForeground()
        }

        private fun takeForeground(): List<Int> =
            synchronized(foreground) { foreground.toList().also { foreground.clear() } }
    }

    private val main = Handler(Looper.getMainLooper())
    private val records = HashMap<ComponentName, Record>()

    fun start(intent: Intent): ComponentName? = synchronized(records) {
        val record = recordFor(intent) ?: return null
        record.startRequested = true
        val startId = ++record.lastStartId
        val copy = Intent(intent)
        main.post { record.service?.onStartCommand(copy, 0, startId) }
        record.name
    }

    fun stop(intent: Intent): Boolean = synchronized(records) {
        val record = records[intent.component] ?: return false
        record.startRequested = false
        endIfUnused(record)
        true
    }

    private fun stopSelf(name: ComponentName, token: Token, startId: Int): Boolean = synchronized(records) {
        val record = records[name]?.takeIf { it.token === token } ?: return false
        if (startId >= 0 && record.lastStartId != startId) return false
        record.startRequested = false
        endIfUnused(record)
        true
    }

    fun bind(intent: Intent, connection: ServiceConnection, autoCreate: Boolean): Boolean = synchronized(records) {
        if (!autoCreate && intent.component !in records) return serviceType(intent) != null
        val record = recordFor(intent) ?: return false
        val binding = record.bindings.firstOrNull { it.intent.action == intent.action }
            ?: Binding(Intent(intent)).also { record.bindings += it }
        val client = Client(connection, binding, autoCreate)
        record.clients += client
        if (binding.boundToService) {
            if (binding.answered) main.post { deliver(record, client) }
            return true
        }
        binding.boundToService = true
        if (binding.answered) {
            main.post { deliver(record, client) }
            return true
        }
        main.post {
            val service = record.service ?: return@post
            val binder = service.onBind(binding.intent)
            val waiting = synchronized(records) {
                binding.binder = binder
                binding.answered = true
                record.clients.filter { it.binding === binding }
            }
            waiting.forEach { waitingClient -> main.post { deliver(record, waitingClient) } }
        }
        true
    }

    private fun deliver(record: Record, client: Client) {
        if (synchronized(records) { client !in record.clients }) return
        val binder = client.binding.binder
        if (binder == null) {
            client.connection.onNullBinding(record.name)
        } else {
            client.connection.onServiceConnected(record.name, binder)
        }
    }

    fun unbind(connection: ServiceConnection): Unit = synchronized(records) {
        val affected = records.values.filter { record -> record.clients.any { it.connection === connection } }
        require(affected.isNotEmpty()) { "Service not registered: $connection" }
        for (record in affected) {
            val leaving = record.clients.filter { it.connection === connection }
            record.clients -= leaving.toSet()
            for (binding in leaving.map { it.binding }.distinct()) {
                if (record.clients.any { it.binding === binding }) continue
                binding.boundToService = false
                main.post { record.service?.onUnbind(binding.intent) }
            }
            endIfUnused(record)
        }
    }

    private fun endIfUnused(record: Record) {
        if (record.startRequested || record.clients.any { it.keepsAlive }) return
        if (records[record.name] !== record) return
        records.remove(record.name)
        val left = record.clients.toList()
        record.clients.clear()
        left.forEach { client -> main.post { client.connection.onServiceDisconnected(record.name) } }
        main.post {
            val service = record.service ?: return@post
            destroying = true
            try {
                service.onDestroy()
            } finally {
                destroying = false
                record.service = null
                record.token.end()
            }
        }
    }

    private fun recordFor(intent: Intent): Record? {
        val type = serviceType(intent) ?: return null
        val name = requireNotNull(intent.component)
        return records.getOrPut(name) {
            Record(name, type).also { record ->
                main.post {
                    val service = record.type.getDeclaredConstructor().newInstance()
                    service.attach(application, record.token)
                    record.service = service
                    service.onCreate()
                }
            }
        }
    }

    private fun serviceType(intent: Intent): Class<out Service>? {
        val name = requireNotNull(intent.component) { "Service Intent must be explicit: $intent" }
        return try {
            Class.forName(name.className).asSubclass(Service::class.java)
        } catch (_: ClassNotFoundException) {
            Log.w("ServiceHost", "Unable to start service $name: not found")
            null
        }
    }

    companion object {
        @Volatile
        private var destroying = false

        @JvmStatic
        val isDestroyingService: Boolean
            get() = destroying && Looper.myLooper() === Looper.getMainLooper()
    }
}
