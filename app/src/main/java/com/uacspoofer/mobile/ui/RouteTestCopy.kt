package com.uacspoofer.mobile.ui

internal fun routeNetworkLabelCopy(value: String): Pair<String, String>? = when (value) {
    "Tap Start to detect the network" -> value to "برای شناسایی شبکه، «شروع تست» رو بزن"
    "Detecting network…" -> value to "در حال شناسایی شبکه…"
    "Network unavailable" -> value to "شبکه در دسترس نیست"
    else -> null
}
