package com.uacspoofer.mobile.ui

import com.uacspoofer.mobile.engine.direct.DirectExitProvider
import com.uacspoofer.mobile.engine.direct.DirectStatus

internal object DirectExitCopy {
    fun homeHint(persian: Boolean, status: DirectStatus): String? {
        status.pendingExit?.let { return pending(persian, it) }
        return status.missedExit?.let { missed(persian, it) }
    }

    private fun pending(persian: Boolean, exit: DirectExitProvider) = when (exit) {
        DirectExitProvider.AUTOMATIC ->
            if (persian) "وصل هستید · در حال برگشت به حالت عادی…" else "Connected · returning to everyday mode…"
        DirectExitProvider.RISEUP ->
            if (persian) "وصل هستید · در حال فعال کردن حالت جمینای…" else "Connected · turning on Gemini mode…"
        else ->
            if (persian) "وصل هستید · در حال اتصال سرویس خروجی ${name(true, exit)}…"
            else "Connected · connecting the ${name(false, exit)} exit…"
    }

    private fun missed(persian: Boolean, exit: DirectExitProvider) = when (exit) {
        DirectExitProvider.RISEUP ->
            if (persian) "وصل هستید، ولی حالت جمینای فعال نشد" else "Connected, but Gemini mode did not turn on"
        else ->
            if (persian) "وصل هستید، ولی سرویس خروجی ${name(true, exit)} وصل نشد"
            else "Connected, but the ${name(false, exit)} exit did not connect"
    }

    private fun name(persian: Boolean, exit: DirectExitProvider) = when (exit) {
        DirectExitProvider.PSIPHON -> if (persian) "سایفون" else "Psiphon"
        else -> "VPN Gate"
    }
}
