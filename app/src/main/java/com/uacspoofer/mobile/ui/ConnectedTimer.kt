package com.uacspoofer.mobile.ui

import android.os.SystemClock
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.layout.Layout
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import com.uacspoofer.mobile.core.ConnectedSession
import kotlinx.coroutines.delay
import kotlin.math.hypot

@Composable
internal fun ConnectFace(diameter: Dp, timer: (@Composable () -> Unit)?, face: @Composable () -> Unit) {
    Layout(
        content = {
            Column(horizontalAlignment = Alignment.CenterHorizontally) { face() }
            if (timer != null) Box { timer() }
        },
        modifier = Modifier.fillMaxSize(),
    ) { measurables, constraints ->
        val loose = constraints.copy(minWidth = 0, minHeight = 0)
        val label = measurables[0].measure(loose)
        val time = measurables.getOrNull(1)?.measure(loose)
        val gap = 2.dp.roundToPx()
        val shift = if (time == null) 0 else connectFaceShift(
            label.height, time.width, time.height, gap, (diameter / 2 - RING_MARGIN).roundToPx(),
        )
        layout(constraints.maxWidth, constraints.maxHeight) {
            val top = (constraints.maxHeight - label.height) / 2 - shift
            label.place((constraints.maxWidth - label.width) / 2, top)
            time?.place((constraints.maxWidth - time.width) / 2, top + label.height + gap)
        }
    }
}

internal fun connectFaceShift(faceHeight: Int, timerWidth: Int, timerHeight: Int, gap: Int, radius: Int): Int {
    val bottom = faceHeight / 2f + gap + timerHeight
    return if (hypot(timerWidth / 2f, bottom) <= radius) 0 else (gap + timerHeight) / 2
}

@Composable
internal fun ConnectedTimer(since: Long, accent: Color, diameter: Dp) {
    val persian = LocalHomePersian.current
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    fun now() = ConnectedSession.text(SystemClock.elapsedRealtime() - since, persian)
    var text by remember(since, persian) { mutableStateOf(now()) }
    // Counts only while the home screen is visible.
    LaunchedEffect(since, persian, lifecycle) {
        lifecycle.repeatOnLifecycle(Lifecycle.State.STARTED) {
            while (true) {
                text = now()
                delay(1_000 - (SystemClock.elapsedRealtime() - since) % 1_000)
            }
        }
    }
    Text(
        text = text,
        color = lerp(accent, Color.White, 0.82f),
        fontSize = with(LocalDensity.current) { (diameter * 0.093f).coerceAtLeast(SMALLEST_TIME).toSp() },
        fontWeight = FontWeight.Bold,
        fontFamily = homeLocalizedFont(),
        maxLines = 1,
        softWrap = false,
        style = TextStyle(
            fontFeatureSettings = "tnum",
            textDirection = if (persian) TextDirection.Rtl else TextDirection.Ltr,
            shadow = Shadow(color = accent.copy(alpha = 0.55f), offset = Offset.Zero, blurRadius = 10f),
        ),
    )
}

private val RING_MARGIN = 9.dp
private val SMALLEST_TIME = 10.dp
