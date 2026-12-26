package com.uacspoofer.desktop.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Popup
import com.uacspoofer.mobile.R
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay

internal object ToastCenter {
    class Message(val text: String, val millis: Long)

    val messages = Channel<Message>(capacity = 5, onBufferOverflow = BufferOverflow.DROP_OLDEST)

    @Volatile
    var whileHidden: ((text: String) -> Boolean)? = null

    fun show(text: String, millis: Long) {
        if (runCatching { whileHidden?.invoke(text) }.getOrNull() == true) return
        showInWindow(text, millis)
    }

    fun showInWindow(text: String, millis: Long = LONG_MS) {
        messages.trySend(Message(text, millis))
    }

    const val LONG_MS = 3_500L
}

@Composable
internal fun ToastHost() {
    var current by remember { mutableStateOf<ToastCenter.Message?>(null) }
    LaunchedEffect(Unit) {
        for (message in ToastCenter.messages) {
            current = message
            delay(message.millis)
            current = null
        }
    }
    val message = current ?: return
    Popup(alignment = Alignment.BottomCenter, offset = IntOffset(0, -120)) {
        Text(
            message.text,
            color = Color.White,
            fontSize = 14.sp,
            lineHeight = 22.sp,
            fontFamily = if (message.text.any { it in '\u0600'..'\u06FF' }) PersianFont else null,
            textAlign = TextAlign.Center,
            style = androidx.compose.ui.text.TextStyle(textDirection = TextDirection.Content),
            modifier = Modifier
                .padding(horizontal = 24.dp)
                .widthIn(max = 340.dp)
                .background(Color(0xF0303540), RoundedCornerShape(22.dp))
                .padding(horizontal = 18.dp, vertical = 10.dp),
        )
    }
}

private val PersianFont = FontFamily(Font(R.font.vazirmatn_ui_fd_regular))
