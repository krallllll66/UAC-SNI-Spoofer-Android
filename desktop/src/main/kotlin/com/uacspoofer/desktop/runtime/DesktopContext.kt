package com.uacspoofer.desktop.runtime

import android.app.ActivityManager
import android.app.Application
import android.app.NotificationManager
import android.app.StatusBarManager
import android.content.ActivityNotFoundException
import android.content.BroadcastReceiver
import android.content.ClipboardManager
import android.content.ComponentName
import android.content.ContentResolver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.content.ServiceConnection
import android.content.SharedPreferences
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.content.res.AssetManager
import android.content.res.Configuration
import android.content.res.Resources
import android.net.ConnectivityManager
import android.net.wifi.WifiManager
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.Process
import android.telephony.SubscriptionManager
import android.telephony.TelephonyManager
import android.view.WindowManager
import com.uacspoofer.mobile.BuildConfig
import java.io.File
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.Executor

internal class DesktopContext(
    private val application: Application,
    private val data: File,
    programs: File,
) : Context() {
    private class Receiver(val receiver: BroadcastReceiver, val filter: IntentFilter)

    private val main = Handler(Looper.getMainLooper())
    private val preferences = ConcurrentHashMap<String, PreferencesFile>()
    private val receivers = CopyOnWriteArrayList<Receiver>()
    private val resolver = ContentResolver()
    private val packages = PackageManager()
    private val services = ServiceHost(application)
    private val executor = Executor { main.post(it) }
    private val info = ApplicationInfo().apply {
        uid = Process.myUid()
        dataDir = data.absolutePath
        nativeLibraryDir = programs.absolutePath
        sourceDir = programs.absolutePath
    }

    private val networks = lazy { WindowsNetworks(com.uacspoofer.desktop.net.underlay.UnderlaySource(IpHelperSource())).also { it.watch() } }

    private val systemServices: Map<String, Pair<Class<*>, Lazy<Any>>> = mapOf(
        ACTIVITY_SERVICE to service { ActivityManager() },
        CLIPBOARD_SERVICE to service { ClipboardManager() },
        CONNECTIVITY_SERVICE to service { ConnectivityManager(networks.value) },
        NOTIFICATION_SERVICE to service { NotificationManager() },
        POWER_SERVICE to service { PowerManager() },
        TELEPHONY_SERVICE to service { TelephonyManager() },
        TELEPHONY_SUBSCRIPTION_SERVICE to service { SubscriptionManager() },
        WIFI_SERVICE to service { WifiManager(networks.value) },
        WINDOW_SERVICE to service { WindowManager() },
        "statusbar" to service { StatusBarManager() },
    )

    private inline fun <reified T : Any> service(noinline create: () -> T): Pair<Class<*>, Lazy<Any>> =
        T::class.java to lazy(create)

    override fun getSystemService(name: String): Any? = systemServices[name]?.second?.value

    override fun getSystemServiceName(serviceClass: Class<*>): String? =
        systemServices.entries.firstOrNull { it.value.first == serviceClass }?.key

    override fun getApplicationContext(): Context = application
    override fun getPackageName(): String = BuildConfig.APPLICATION_ID
    override fun getPackageManager(): PackageManager = packages
    override fun getApplicationInfo(): ApplicationInfo = info
    override fun getContentResolver(): ContentResolver = resolver
    override fun getResources(): Resources = Resources.getSystem()
    override fun getAssets(): AssetManager = resources.assets
    override fun getMainExecutor(): Executor = executor

    override fun getDataDir(): File = data
    override fun getFilesDir(): File = folder("files")
    override fun getCacheDir(): File = folder("cache")
    override fun getNoBackupFilesDir(): File = folder("no_backup")
    override fun getExternalCacheDir(): File = cacheDir
    override fun getExternalFilesDir(type: String?): File = if (type == null) filesDir else folder("files/$type")
    override fun getDir(name: String, mode: Int): File = folder("app_$name")

    private fun folder(name: String): File = File(data, name).apply { mkdirs() }

    override fun getSharedPreferences(name: String, mode: Int): SharedPreferences {
        require('/' !in name && '\\' !in name) { "File $name contains a path separator" }
        return preferences.computeIfAbsent(name) { PreferencesFile(File(folder("shared_prefs"), "$name.xml")) }
    }

    fun flushPreferences(): Boolean {
        PreferencesFile.awaitWriter(seconds = 5)
        return preferences.values.map { it.save() }.all { it }
    }

    override fun createConfigurationContext(overrideConfiguration: Configuration): Context =
        object : android.content.ContextWrapper(this) {
            private val own = Resources(assets, this@DesktopContext.resources.displayMetrics, overrideConfiguration)
            override fun getResources(): Resources = own
        }

    override fun startActivity(intent: Intent) {
        val address = intent.data?.toString()
        if (intent.action != Intent.ACTION_VIEW || address == null) {
            throw ActivityNotFoundException("No Activity found to handle $intent")
        }
        Explorer.openLink(address)
    }

    override fun startService(service: Intent): ComponentName? = services.start(service)
    override fun startForegroundService(service: Intent): ComponentName? = services.start(service)
    override fun stopService(service: Intent): Boolean = services.stop(service)

    override fun bindService(service: Intent, connection: ServiceConnection, flags: Int): Boolean =
        services.bind(service, connection, flags and BIND_AUTO_CREATE != 0)

    override fun unbindService(connection: ServiceConnection) = services.unbind(connection)

    override fun registerReceiver(receiver: BroadcastReceiver, filter: IntentFilter): Intent? {
        receivers += Receiver(receiver, filter)
        return null
    }

    override fun unregisterReceiver(receiver: BroadcastReceiver) {
        require(receivers.removeIf { it.receiver === receiver }) { "Receiver not registered: $receiver" }
    }

    override fun sendBroadcast(intent: Intent) {
        val copy = Intent(intent)
        main.post {
            receivers.filter { it.filter.hasAction(copy.action) }
                .filter { it in receivers }
                .forEach { it.receiver.onReceive(application, copy) }
        }
    }

    fun close() {
        if (networks.isInitialized()) networks.value.close()
    }
}
