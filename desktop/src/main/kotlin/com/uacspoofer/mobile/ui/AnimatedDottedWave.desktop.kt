package com.uacspoofer.mobile.ui

import android.content.res.AndroidRes
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.State
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.drawIntoCanvas
import androidx.compose.ui.graphics.toArgb
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.uacspoofer.desktop.ui.ComposeBridge
import com.uacspoofer.mobile.R
import com.uacspoofer.mobile.ui.theme.UacColors
import kotlin.math.max
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.collectLatest
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.withContext
import org.jetbrains.skia.Bitmap
import org.jetbrains.skia.Codec
import org.jetbrains.skia.Data
import org.jetbrains.skia.FilterMipmap
import org.jetbrains.skia.FilterMode
import org.jetbrains.skia.FilterTileMode
import org.jetbrains.skia.GradientStyle
import org.jetbrains.skia.Image
import org.jetbrains.skia.ImageFilter
import org.jetbrains.skia.MipmapMode
import org.jetbrains.skia.Paint
import org.jetbrains.skia.Rect
import org.jetbrains.skia.Shader

@Composable
internal fun AnimatedDottedWave(
    accent: Color,
    motionEnabled: Boolean = true,
    modifier: Modifier = Modifier,
    secondary: Color? = null,
    glowBlurPx: Float = 8f,
    glowAlpha: Float = 0.72f,
) {
    val frame = rememberWaveFrame(motionEnabled)
    Box(
        modifier = modifier
            .clipToBounds()
            .background(
                if (secondary == null) {
                    Brush.verticalGradient(
                        0f to UacColors.BackgroundBottom.copy(alpha = 0.10f),
                        0.22f to accent.copy(alpha = 0.025f),
                        1f to UacColors.BackgroundBottom.copy(alpha = 0.58f),
                    )
                } else {
                    Brush.verticalGradient(
                        0f to UacColors.BackgroundBottom.copy(alpha = 0.10f),
                        0.22f to accent.copy(alpha = 0.025f),
                        0.62f to secondary.copy(alpha = 0.025f),
                        1f to UacColors.BackgroundBottom.copy(alpha = 0.58f),
                    )
                },
            ),
    ) {
        Canvas(Modifier.fillMaxSize()) {
            val image = frame.value ?: return@Canvas
            if (secondary == null) {
                Paint().use { paint ->
                    paint.color = accent.toArgb()
                    drawWave(image, paint)
                }
            } else {
                drawNeonWave(image, accent, secondary, glowBlurPx * density / PHONE_DENSITY, glowAlpha)
            }
        }
    }
}

private fun DrawScope.drawWave(image: Image, paint: Paint) {
    val scale = max(size.width / image.width, size.height / image.height)
    val source = Size(size.width / scale, size.height / scale)
    val left = (image.width - source.width) / 2f
    val top = (image.height - source.height) / 2f
    drawIntoCanvas { canvas ->
        ComposeBridge.skiaCanvas(canvas).drawImageRect(
            image,
            Rect.makeXYWH(left, top, source.width, source.height),
            Rect.makeWH(size.width, size.height),
            WaveSampling,
            paint,
            true,
        )
    }
}

private fun DrawScope.drawNeonWave(image: Image, start: Color, end: Color, blur: Float, glowAlpha: Float) {
    val tint = Shader.makeLinearGradient(
        0f, 0f, size.width, 0f,
        intArrayOf(start.toArgb(), start.toArgb(), end.toArgb(), end.toArgb()),
        floatArrayOf(0f, 0.38f, 0.62f, 1f),
        GradientStyle(FilterTileMode.CLAMP, true, org.jetbrains.skia.Matrix33.IDENTITY),
    )
    Paint().use { paint ->
        paint.shader = tint
        drawIntoCanvas { canvas ->
            val native = ComposeBridge.skiaCanvas(canvas)
            Paint().use { glow ->
                glow.setAlphaf(glowAlpha.coerceIn(0f, 1f))
                if (blur >= 0.5f) {
                    val sigma = blur * 0.57735f + 0.5f
                    ImageFilter.makeBlur(sigma, sigma, FilterTileMode.CLAMP).use { glow.imageFilter = it }
                }
                native.saveLayer(Rect.makeWH(size.width, size.height), glow)
                drawWave(image, paint)
                native.restore()
            }
        }
        drawWave(image, paint)
    }
    tint.close()
}

@Composable
private fun rememberWaveFrame(motionEnabled: Boolean): State<Image?> {
    val frame = remember { mutableStateOf<Image?>(null) }
    val lifecycle = LocalLifecycleOwner.current.lifecycle
    val motion = rememberUpdatedState(motionEnabled)
    val window = rememberUpdatedState(LocalWindowInfo.current)
    LaunchedEffect(lifecycle) {
        val file = withContext(Dispatchers.IO) { WaveFile.open() }
        try {
            val active = snapshotFlow { window.value.isWindowFocused }
            val pace = combine(snapshotFlow { motion.value }, lifecycle.currentStateFlow, active, ::wavePace)
            playWave(file.clock, pace) { index ->
                val next = withContext(Dispatchers.Default) { file.frame(index) }
                frame.value.also { frame.value = next }?.close()
            }
        } finally {
            withContext(NonCancellable + Dispatchers.Default) { file.close() }
        }
    }
    return frame
}

internal class WaveClock(durations: List<Int>) {
    private val ends = LongArray(durations.size).also { ends ->
        var end = 0L
        durations.forEachIndexed { index, duration ->
            end += duration.coerceAtLeast(1)
            ends[index] = end
        }
    }
    val loopMillis: Long = ends.last()

    fun frameAt(millis: Long): Int {
        val found = ends.binarySearch(millis % loopMillis)
        return if (found >= 0) found + 1 else -found - 1
    }

    fun millisToNext(millis: Long): Long = ends[frameAt(millis)] - millis % loopMillis
}

internal enum class WavePace(val leastWaitMs: Long) {
    Still(0),

    Calm(80),

    Full(0),
}

internal fun wavePace(wanted: Boolean, state: Lifecycle.State, windowActive: Boolean): WavePace = when {
    !wanted || !state.isAtLeast(Lifecycle.State.STARTED) -> WavePace.Still
    windowActive -> WavePace.Full
    else -> WavePace.Calm
}

internal suspend fun playWave(
    clock: WaveClock,
    pace: Flow<WavePace>,
    millis: () -> Long = { System.nanoTime() / 1_000_000 },
    wait: suspend (Long) -> Unit = { delay(it) },
    show: suspend (Int) -> Unit,
) {
    var position = 0L
    show(0)
    pace.distinctUntilChanged().collectLatest { now ->
        if (now == WavePace.Still) return@collectLatest
        val start = millis() - position
        while (true) {
            wait(maxOf(clock.millisToNext(position), now.leastWaitMs))
            position = millis() - start
            show(clock.frameAt(position))
        }
    }
}

private class WaveFile(private val data: Data, private val codec: Codec) : AutoCloseable {
    val clock = WaveClock(codec.framesInfo.map { it.duration })
    private val pixels = Bitmap().apply { allocPixels(codec.imageInfo) }
    private val alpha = Bitmap()

    fun frame(index: Int): Image {
        codec.readPixels(pixels, index)
        check(pixels.extractAlpha(alpha)) { "No memory for a frame of the wave" }
        return Image.makeFromBitmap(alpha)
    }

    override fun close() {
        alpha.close()
        pixels.close()
        codec.close()
        data.close()
    }

    companion object {
        fun open(): WaveFile {
            val path = AndroidRes.file(R.drawable.uac_digital_wave)
            val data = Data.makeFromBytes(AndroidRes.open(path).use { it.readBytes() })
            return WaveFile(data, Codec.makeFromData(data))
        }
    }
}

private const val PHONE_DENSITY = 2.75f

private val WaveSampling = FilterMipmap(FilterMode.LINEAR, MipmapMode.LINEAR)
