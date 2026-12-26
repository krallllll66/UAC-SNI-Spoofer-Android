package com.uacspoofer.mobile.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextMeasurer
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.profiles.CountryMetadata
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import java.util.Locale

@Composable
internal fun HomeCardItem(
    value: AnnotatedString,
    label: String,
    detail: String,
    detailColor: Color,
    modifier: Modifier = Modifier,
    valueSize: Float? = null,
    valueColor: Color = Color.White,
    icon: @Composable () -> Unit,
) {
    val tuned = styleTokens()
    val font = homeLocalizedFont()
    val direction = if (LocalHomePersian.current) TextDirection.Rtl else TextDirection.Ltr
    val narrow = LocalConfiguration.current.screenWidthDp < 350
    val usual = (valueSize ?: HomeFit.insightValueSize(tuned)) - if (narrow) 1f else 0f
    val labelSize = HomeFit.insightLabelSize(tuned)
    val measurer = rememberTextMeasurer()
    val valueStyle = LocalTextStyle.current.merge(TextStyle(fontWeight = FontWeight(tuned?.insightValueWeight ?: 700), fontFamily = font))
    val lineStyle = LocalTextStyle.current.merge(TextStyle(fontWeight = FontWeight.Medium, fontFamily = font, textDirection = direction))
    Row(
        modifier = modifier,
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.Center,
    ) {
        icon()
        Spacer(Modifier.width(if (narrow) 6.dp else 8.dp))
        BoxWithConstraints(Modifier.weight(1f, fill = false)) {
            val room = constraints.maxWidth
            val size = remember(value, room, usual) {
                fitting(usual, HomeFit.SmallestText, 1f) { measurer.width(value, valueStyle.copy(fontSize = it.sp)) <= room }
            }
            val line = remember(label, detail, room, labelSize) {
                fun text(name: String, scale: Float) = secondLine(name, detail, detailColor, HomeFit.insightDetailSize(tuned) * scale)
                fun fits(name: String, scale: Float) =
                    measurer.width(text(name, scale), lineStyle.copy(fontSize = (labelSize * scale).sp)) <= room
                val whole = fitting(1f, 0.88f, 0.06f) { fits(label, it) }
                val name = if (detail.isEmpty() || fits(label, whole)) label else ""
                val scale = if (name == label) whole else fitting(1f, 0.82f, 0.06f) { fits("", it) }
                text(name, scale) to scale
            }
            Column {
                Text(
                    value,
                    color = valueColor,
                    fontSize = size.sp,
                    lineHeight = (usual * HomeFit.InsightLine.value).sp,
                    style = valueStyle,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    line.first,
                    color = UacColors.TextSecondary,
                    fontSize = (labelSize * line.second).sp,
                    lineHeight = (labelSize * HomeFit.InsightLine.value).sp,
                    style = lineStyle,
                    maxLines = 1,
                    softWrap = false,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}

private fun secondLine(label: String, detail: String, color: Color, detailSize: Float) = buildAnnotatedString {
    append(label)
    if (label.isNotEmpty() && detail.isNotEmpty()) append(' ')
    withStyle(SpanStyle(color = color, fontSize = detailSize.sp)) { append(detail) }
}

private fun TextMeasurer.width(text: AnnotatedString, style: TextStyle): Int =
    measure(text, style, maxLines = 1, softWrap = false).size.width

internal fun fitting(from: Float, floor: Float, step: Float, fits: (Float) -> Boolean): Float {
    var size = from
    while (size - step >= floor - 0.001f && !fits(size)) size -= step
    return size
}
internal fun pingBars(latencyMs: Long?): Int = when {
    latencyMs == null -> 0
    latencyMs <= 120L -> 4
    latencyMs <= 250L -> 3
    latencyMs <= 500L -> 2
    else -> 1
}

@Composable
internal fun PingBars(latencyMs: Long?, color: Color, size: Dp) {
    val lit = pingBars(latencyMs)
    Row(
        modifier = Modifier.size(size),
        verticalAlignment = Alignment.Bottom,
        horizontalArrangement = Arrangement.SpaceEvenly,
    ) {
        repeat(4) { index ->
            Box(
                Modifier
                    .width(size * 0.16f)
                    .height(size * (0.31f + 0.21f * index))
                    .background(
                        if (index < lit) color else Color.White.copy(alpha = 0.16f),
                        RoundedCornerShape(50),
                    ),
            )
        }
    }
}

internal fun errorBadge(errors: Int): String = when {
    errors <= 0 -> ""
    errors > 99 -> "99+"
    else -> errors.toString()
}

@Composable
internal fun HomeCardBadged(errors: Int, color: Color, icon: @Composable () -> Unit) {
    val text = errorBadge(errors)
    Box {
        icon()
        if (text.isNotEmpty()) {
            Box(
                Modifier
                    .align(Alignment.TopStart)
                    .offset(x = (-8).dp, y = (-7).dp)
                    .height(16.dp)
                    .widthIn(min = 16.dp)
                    .background(color, RoundedCornerShape(50))
                    .padding(horizontal = 3.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text,
                    color = Color.White,
                    fontSize = HomeFit.SmallestText.sp,
                    lineHeight = 16.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = homeLocalizedFont(),
                    maxLines = 1,
                    softWrap = false,
                )
            }
        }
    }
}

@Composable
internal fun HomeCardFlag(drawable: Int, width: Dp) {
    val shape = RoundedCornerShape(3.dp)
    Image(
        painter = painterResource(drawable),
        contentDescription = null,
        contentScale = ContentScale.Crop,
        modifier = Modifier
            .size(width, width * 2 / 3)
            .clip(shape)
            .border(0.5.dp, Color.White.copy(alpha = 0.22f), shape),
    )
}

internal fun homeCountryName(country: CountryMetadata, persian: Boolean): String? {
    val code = country.countryCode ?: return null
    return (if (persian) SHORT_PERSIAN[code] else SHORT_ENGLISH[code])
        ?: Locale("", code).getDisplayCountry(if (persian) Locale("fa") else Locale.ENGLISH)
            .ifBlank { country.countryName }
}

private val SHORT_PERSIAN = mapOf("US" to "آمریکا", "AE" to "امارات", "GB" to "بریتانیا", "CZ" to "چک", "BA" to "بوسنی")
private val SHORT_ENGLISH = mapOf("US" to "USA", "AE" to "UAE", "GB" to "UK", "CZ" to "Czechia", "BA" to "Bosnia")
