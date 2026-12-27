package com.uacspoofer.mobile.ui

internal fun settingsSectionIndex(
    firstVisibleItem: Int,
    canScrollBackward: Boolean,
    canScrollForward: Boolean,
    sectionCount: Int,
): Int {
    if (sectionCount <= 0) return 0
    val last = sectionCount - 1
    if (canScrollBackward && !canScrollForward) return last
    return firstVisibleItem.coerceIn(0, last)
}

internal fun settingsTapIsOver(tapped: Int?, settledAt: Int?, scrolled: Int): Boolean =
    tapped != null && settledAt != null && settledAt != scrolled

internal fun settingsMarkedSection(tapped: Int?, settledAt: Int?, scrolled: Int): Int =
    if (tapped != null && !settingsTapIsOver(tapped, settledAt, scrolled)) tapped else scrolled

internal fun settingsPersianDigits(text: String): String {
    if (text.none { it in '0'..'9' }) return text
    val out = StringBuilder(text.length)
    for (char in text) {
        out.append(if (char in '0'..'9') '\u06F0' + (char - '0') else char)
    }
    return out.toString()
}
