package com.uacspoofer.desktop.runtime

import com.sun.jna.Function
import com.sun.jna.Memory
import com.sun.jna.Native
import com.sun.jna.Pointer
import com.sun.jna.platform.win32.Guid
import com.sun.jna.platform.win32.Ole32
import com.sun.jna.platform.win32.OleAuto
import com.sun.jna.platform.win32.WTypes
import com.sun.jna.platform.win32.WinDef
import com.sun.jna.ptr.IntByReference
import com.sun.jna.ptr.PointerByReference

internal class NetworkProfile(
    val name: String?,
    val id: String,
    val internet: Boolean,
    val metered: Boolean,
    val roaming: Boolean,
)

internal object NetworkProfiles {
    fun forAdapter(adapterGuid: String): NetworkProfile? {
        val initialised = Ole32.INSTANCE.CoInitializeEx(null, Ole32.COINIT_MULTITHREADED).toInt() >= 0
        try {
            val manager = PointerByReference()
            val created = Ole32.INSTANCE.CoCreateInstance(
                Guid.CLSID(LIST_MANAGER_CLASS), null, WTypes.CLSCTX_ALL, Guid.IID(LIST_MANAGER), manager,
            )
            if (created.toInt() != 0) return null
            return Com(manager.value).use { find(it, adapterGuid) }
        } finally {
            if (initialised) Ole32.INSTANCE.CoUninitialize()
        }
    }

    private fun find(manager: Com, adapterGuid: String): NetworkProfile? {
        val connections = manager.child(GET_NETWORK_CONNECTIONS) ?: return null
        connections.use {
            while (true) {
                val item = PointerByReference()
                val fetched = IntByReference()
                if (connections.call(ENUM_NEXT, 1, item, fetched) != 0 || fetched.value != 1) return null
                Com(item.value).use { connection ->
                    if (connection.guid(CONNECTION_ADAPTER_ID).equals(adapterGuid, ignoreCase = true)) {
                        return describe(connection)
                    }
                }
            }
        }
    }

    private fun describe(connection: Com): NetworkProfile? {
        val connectivity = connection.int(CONNECTION_CONNECTIVITY) ?: 0
        val cost = connection.query(CONNECTION_COST)?.use { it.int(COST_GET) } ?: 0
        return connection.child(CONNECTION_NETWORK)?.use { network ->
            NetworkProfile(
                name = network.string(NETWORK_NAME),
                id = network.guid(NETWORK_ID) ?: return null,
                internet = connectivity and (IPV4_INTERNET or IPV6_INTERNET) != 0,
                metered = cost and (COST_FIXED or COST_VARIABLE) != 0,
                roaming = cost and COST_ROAMING != 0,
            )
        }
    }

    private class Com(private val self: Pointer) : AutoCloseable {
        fun call(position: Int, vararg arguments: Any?): Int {
            val table = self.getPointer(0)
            val function = Function.getFunction(table.getPointer(position.toLong() * Native.POINTER_SIZE))
            return function.invokeInt(arrayOf(self, *arguments))
        }

        fun child(position: Int): Com? {
            val result = PointerByReference()
            return if (call(position, result) == 0 && result.value != null) Com(result.value) else null
        }

        fun query(interfaceId: String): Com? {
            val result = PointerByReference()
            val id = Guid.GUID(interfaceId).also { it.write() }
            return if (call(QUERY_INTERFACE, id.pointer, result) == 0) Com(result.value) else null
        }

        fun int(position: Int): Int? {
            val result = IntByReference()
            return if (call(position, result) == 0) result.value else null
        }

        fun guid(position: Int): String? {
            val result = Memory(16)
            return if (call(position, result) == 0) Guid.GUID(result).toGuidString() else null
        }

        fun string(position: Int): String? {
            val result = PointerByReference()
            if (call(position, result) != 0 || result.value == null) return null
            val text = result.value.getWideString(0)
            OleAuto.INSTANCE.SysFreeString(WTypes.BSTR(result.value))
            return text
        }

        override fun close() {
            call(RELEASE)
        }
    }

    private const val LIST_MANAGER_CLASS = "{DCB00C01-570F-4A9B-8D69-199FDBA5723B}"
    private const val LIST_MANAGER = "{DCB00000-570F-4A9B-8D69-199FDBA5723B}"
    private const val CONNECTION_COST = "{DCB0000A-570F-4A9B-8D69-199FDBA5723B}"

    private const val QUERY_INTERFACE = 0
    private const val RELEASE = 2
    private const val GET_NETWORK_CONNECTIONS = 9
    private const val ENUM_NEXT = 8
    private const val CONNECTION_NETWORK = 7
    private const val CONNECTION_CONNECTIVITY = 10
    private const val CONNECTION_ADAPTER_ID = 12
    private const val NETWORK_NAME = 7
    private const val NETWORK_ID = 11
    private const val COST_GET = 3

    private const val IPV4_INTERNET = 0x40
    private const val IPV6_INTERNET = 0x400
    private const val COST_FIXED = 0x2
    private const val COST_VARIABLE = 0x4
    private const val COST_ROAMING = 0x40000
}
