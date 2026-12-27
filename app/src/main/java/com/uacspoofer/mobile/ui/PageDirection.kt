package com.uacspoofer.mobile.ui

import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

internal const val PAGE_TOP_GAP_DP = 10

internal fun pageTopGapDp(topInsetPx: Int): Int = if (topInsetPx > 0) 0 else PAGE_TOP_GAP_DP

@Composable
internal fun Modifier.pageSafeDrawingPadding(): Modifier {
    val insets = WindowInsets.safeDrawing
    val gap = pageTopGapDp(insets.getTop(LocalDensity.current))
    return padding(insets.asPaddingValues()).padding(top = gap.dp)
}

@Composable
internal fun PageHeaderDirection(content: @Composable () -> Unit) {
    val base = LocalTextStyle.current
    val style = if (LocalHomePersian.current && base.textAlign == TextAlign.Right) {
        base.copy(textAlign = TextAlign.Left)
    } else {
        base
    }
    CompositionLocalProvider(
        LocalLayoutDirection provides LayoutDirection.Ltr,
        LocalTextStyle provides style,
        content = content,
    )
}

internal fun nextTitleFontSp(current: Float, smallest: Float, overflows: Boolean): Float =
    if (overflows && current > smallest) (current - 1.5f).coerceAtLeast(smallest) else current

@Composable
internal fun OneLineTitle(
    text: String,
    color: Color,
    fontSp: Float,
    modifier: Modifier = Modifier,
    smallestSp: Float = 13f,
    fontWeight: FontWeight? = null,
    textAlign: TextAlign? = null,
    style: TextStyle = LocalTextStyle.current,
) {
    var size by remember(text, fontSp) { mutableFloatStateOf(fontSp) }
    Text(
        text = text,
        modifier = modifier,
        color = color,
        fontSize = size.sp,
        fontWeight = fontWeight,
        textAlign = textAlign,
        maxLines = 1,
        softWrap = false,
        overflow = if (size > smallestSp) TextOverflow.Clip else TextOverflow.Ellipsis,
        style = style,
        onTextLayout = { result -> size = nextTitleFontSp(size, smallestSp, result.hasVisualOverflow) },
    )
}

@Composable
internal fun PageDirection(content: @Composable () -> Unit) {
    val persian = LocalHomePersian.current
    val base = LocalTextStyle.current
    val style = if (persian) {
        base.copy(
            fontFamily = homeLocalizedFont() ?: base.fontFamily,
            textDirection = TextDirection.Content,
            textAlign = if (base.textAlign == TextAlign.Center) TextAlign.Center else TextAlign.Right,
        )
    } else {
        base
    }
    CompositionLocalProvider(
        LocalLayoutDirection provides if (persian) LayoutDirection.Rtl else LayoutDirection.Ltr,
        LocalTextStyle provides style,
        content = content,
    )
}
