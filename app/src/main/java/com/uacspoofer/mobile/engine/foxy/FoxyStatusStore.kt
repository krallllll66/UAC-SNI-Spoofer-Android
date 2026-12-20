package com.uacspoofer.mobile.engine.foxy

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Live connect progress for the Foxy engine (drives the home progress card). */
object FoxyStatusStore {
    /** Index reported once every stage finished. */
    const val DONE_INDEX = 7

    /**
     * Stages: 0 account, 1 pass, 2 server list, 3 country, 4 server dial,
     * 5 local tunnel, 6 VPN interface; [DONE_INDEX] = connected.
     * [log] keeps the last detail lines for the live report sheet.
     */
    data class Status(
        val index: Int = 0,
        val failed: Boolean = false,
        val detail: String = "",
        val startedAt: Long = 0L,
        val log: List<String> = emptyList(),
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
        mutableStatus.value = mutableStatus.value.let { cur ->
            cur.copy(index = index, failed = false, detail = detail, log = appendLog(cur.log, detail))
        }
    }

    private fun appendLog(log: List<String>, line: String): List<String> {
        val clean = line.trim()
        if (clean.isEmpty() || log.lastOrNull() == clean) return log
        return (log + clean).takeLast(24)
    }

    fun fail(detail: String) {
        mutableStatus.value = mutableStatus.value.let { cur ->
            cur.copy(failed = true, detail = detail, log = appendLog(cur.log, detail))
        }
    }

    fun done() {
        mutableStatus.value = mutableStatus.value.copy(index = DONE_INDEX, failed = false, detail = "")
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
