package androidx.compose.ui.graphics

import com.uacspoofer.desktop.ui.ComposeBridge

val Canvas.nativeCanvas: android.graphics.Canvas
    get() = android.graphics.Canvas(ComposeBridge.skiaCanvas(this))

fun android.graphics.Bitmap.asImageBitmap(): ImageBitmap = skia.asComposeImageBitmap()
