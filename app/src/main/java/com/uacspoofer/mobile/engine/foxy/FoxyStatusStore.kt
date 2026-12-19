package com.uacspoofer.mobile.engine.foxy

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Live connect progress for the Foxy engine (drives the home progress card). */
object FoxyStatusStore {
    /** Steps: 0 account, 1 pass, 2 country, 3 server, 4 tunnel; 5 = done. */
    data class Status(
        val index: Int = 0,
        val failed: Boolean = false,
        val detail: String = "",
        val startedAt: Long = 0L,
    )

    private val mutableStatus = MutableStateFlow(Status())
    val status: StateFlow<Status> = mutableStatus.asStateFlow()

    /** Country picked for this session, e.g. "🇩🇪 Germany" (empty until known). */
    private val mutableCountry = MutableStateFlow("")
    val country: StateFlow<String> = mutableCountry.asStateFlow()

    private val mutableCountryCode = MutableStateFlow("")
    val countryCode: StateFlow<String> = mutableCountryCode.asStateFlow()

    fun setCountryCode(code: String) {
        mutableCountryCode.value = code
    }

    fun begin() {
        mutableStatus.value = Status(startedAt = System.currentTimeMillis())
        mutableCountry.value = ""
        mutableCountryCode.value = ""
    }

    fun step(index: Int, detail: String) {
        mutableStatus.value = mutableStatus.value.copy(index = index, failed = false, detail = detail)
    }

    fun fail(detail: String) {
        mutableStatus.value = mutableStatus.value.copy(failed = true, detail = detail)
    }

    fun done() {
        mutableStatus.value = mutableStatus.value.copy(index = 5, failed = false, detail = "")
    }

    fun setCountry(label: String) {
        mutableCountry.value = label
    }

    fun reset() {
        mutableCountryCode.value = ""
        mutableStatus.value = Status()
        mutableCountry.value = ""
    }
}
