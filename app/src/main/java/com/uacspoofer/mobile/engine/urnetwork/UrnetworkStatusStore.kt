// URnetwork engine for SCD-COR. The core program (core/urnetwork) and the event format are ported
// from MLM VPN (GPL-3.0, github.com/mlmvpn/mlmvpn_android); the SDK is URnetwork's (MPL-2.0).
package com.uacspoofer.mobile.engine.urnetwork

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

data class UrnetworkCountry(val code: String, val name: String, val count: Int)

data class UrnetworkStatus(
    val active: Boolean = false,
    /** Plain stage names from the core: start, device, connect, registered ... */
    val stage: String = "",
    val listening: Boolean = false,
    /** Providers currently carrying traffic. */
    val added: Int = 0,
    val target: Int = 0,
    val evaluating: Int = 0,
    val evalFailed: Int = 0,
    val notAdded: Int = 0,
    val removed: Int = 0,
    val stall: String = "",
    /** Providers in the chosen location, from the core's own list. */
    val providers: Int = 0,
    val countries: List<UrnetworkCountry> = emptyList(),
    /** The account's data is used up: URnetwork carries nothing until the next grant. */
    val insufficient: Boolean = false,
    val blocker: Boolean = false,
    val blocked: Long = 0L,
    val accountName: String? = null,
    val error: String? = null,
    val log: List<String> = emptyList(),
)

object UrnetworkStatusStore {
    private val mutable = MutableStateFlow(UrnetworkStatus())
    val status: StateFlow<UrnetworkStatus> = mutable.asStateFlow()

    fun begin() = mutable.update { UrnetworkStatus(active = true, accountName = it.accountName) }

    fun end() = mutable.update { it.copy(active = false, listening = false, added = 0) }

    fun update(block: (UrnetworkStatus) -> UrnetworkStatus) = mutable.update(block)

    fun account(name: String?) = mutable.update { it.copy(accountName = name) }

    fun line(text: String) = mutable.update { it.copy(log = (it.log + text).takeLast(40)) }

    fun fail(message: String) = mutable.update { it.copy(error = message) }
}
