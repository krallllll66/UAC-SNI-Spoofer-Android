package com.uacspoofer.desktop.shell

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.width
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.ExperimentalComposeUiApi
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.platform.WindowInfo
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens

private val MAX_WIDTH = 480.dp

@OptIn(ExperimentalComposeUiApi::class)
@Composable
internal fun PhoneColumn(content: @Composable () -> Unit) {
    val window = LocalWindowInfo.current
    val density = LocalDensity.current
    val whole = window.containerSize
    val width = minOf(whole.width, with(density) { MAX_WIDTH.roundToPx() })
    val column = remember(window, width, whole.height) {
        object : WindowInfo by window {
            override val containerSize = IntSize(width, whole.height)
        }
    }
    Box(Modifier.fillMaxSize().background(windowBackground()), contentAlignment = Alignment.TopCenter) {
        Box(Modifier.width(with(density) { width.toDp() }).fillMaxHeight().clipToBounds()) {
            CompositionLocalProvider(LocalWindowInfo provides column, content = content)
        }
    }
}

private fun windowBackground(): Brush {
    val style = styleTokens()
    return Brush.verticalGradient(
        listOf(
            opaqueTop(),
            (style?.bgMid ?: UacColors.BackgroundMiddle).compositeOver(Color.Black),
            (style?.bgBottom ?: UacColors.BackgroundBottom).compositeOver(Color.Black),
        ),
    )
}

internal fun opaqueTop(): Color = (styleTokens()?.bgTop ?: UacColors.BackgroundTop).compositeOver(Color.Black)