package com.uacspoofer.mobile.ui

import androidx.compose.ui.text.AnnotatedString

internal fun faDigits(text: String): String = buildString(text.length) {
    text.forEach { append(if (it in '0'..'9') '\u06F0' + (it - '0') else it) }
}

internal fun faDigits(value: Int): String = faDigits(value.toString())

private val FlowTechRun = Regex("[A-Za-z0-9\\[][A-Za-z0-9.:/_%+\\-\\[\\]@=,]*")

internal fun flowTechText(text: String): AnnotatedString =
    homeLatinDigits(FlowTechRun.replace(text) { m -> if (m.value.any { it.isDigit() }) homeLtr(m.value) else m.value })
