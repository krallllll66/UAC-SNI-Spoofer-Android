package androidx.compose.ui.text.font

import android.content.res.AndroidRes
import androidx.compose.ui.text.platform.Font as SkiaFont

fun Font(resId: Int, weight: FontWeight = FontWeight.Normal, style: FontStyle = FontStyle.Normal): Font {
    val path = AndroidRes.file(resId)
    return SkiaFont(path, { AndroidRes.open(path).use { it.readBytes() } }, weight, style)
}
