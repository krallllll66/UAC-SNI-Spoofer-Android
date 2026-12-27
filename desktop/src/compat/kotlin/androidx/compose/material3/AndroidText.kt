package androidx.compose.material3

import androidx.compose.foundation.text.BasicText
import androidx.compose.foundation.text.InlineTextContent
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.takeOrElse
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalFontFamilyResolver
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.Paragraph
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.TextLayoutResult
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontStyle
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.LineHeightStyle
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDecoration
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Constraints
import androidx.compose.ui.unit.Density
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.isUnspecified
import androidx.compose.ui.unit.sp
import kotlin.math.roundToInt

@Composable
fun Text(
    text: String,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    fontSize: TextUnit = TextUnit.Unspecified,
    fontStyle: FontStyle? = null,
    fontWeight: FontWeight? = null,
    fontFamily: FontFamily? = null,
    letterSpacing: TextUnit = TextUnit.Unspecified,
    textDecoration: TextDecoration? = null,
    textAlign: TextAlign? = null,
    lineHeight: TextUnit = TextUnit.Unspecified,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    maxLines: Int = Int.MAX_VALUE,
    minLines: Int = 1,
    onTextLayout: ((TextLayoutResult) -> Unit)? = null,
    style: TextStyle = LocalTextStyle.current,
) {
    val merged = mergedStyle(
        style, color, fontSize, fontStyle, fontWeight, fontFamily, letterSpacing, textDecoration, textAlign, lineHeight,
    )
    val runs = remember(text) { persianRuns(text) }
    @Suppress("NAME_SHADOWING") val modifier = modifier.centeredInLine(merged)
    when {
        runs.isEmpty() -> BasicText(text, modifier, merged, onTextLayout, overflow, softWrap, maxLines, minLines)
        runs.singleOrNull() == text.indices ->
            BasicText(text, modifier, merged.copy(letterSpacing = 0.sp), onTextLayout, overflow, softWrap, maxLines, minLines)
        else -> BasicText(
            remember(text) { AnnotatedString(text).withoutPersianSpacing(runs) },
            modifier, merged, onTextLayout, overflow, softWrap, maxLines, minLines,
        )
    }
}

@Composable
fun Text(
    text: AnnotatedString,
    modifier: Modifier = Modifier,
    color: Color = Color.Unspecified,
    fontSize: TextUnit = TextUnit.Unspecified,
    fontStyle: FontStyle? = null,
    fontWeight: FontWeight? = null,
    fontFamily: FontFamily? = null,
    letterSpacing: TextUnit = TextUnit.Unspecified,
    textDecoration: TextDecoration? = null,
    textAlign: TextAlign? = null,
    lineHeight: TextUnit = TextUnit.Unspecified,
    overflow: TextOverflow = TextOverflow.Clip,
    softWrap: Boolean = true,
    maxLines: Int = Int.MAX_VALUE,
    minLines: Int = 1,
    inlineContent: Map<String, InlineTextContent> = mapOf(),
    onTextLayout: (TextLayoutResult) -> Unit = {},
    style: TextStyle = LocalTextStyle.current,
) {
    val merged = mergedStyle(
        style, color, fontSize, fontStyle, fontWeight, fontFamily, letterSpacing, textDecoration, textAlign, lineHeight,
    )
    val shown = remember(text) { text.withoutPersianSpacing(persianRuns(text.text)) }
    BasicText(shown, modifier.centeredInLine(merged), merged, onTextLayout, overflow, softWrap, maxLines, minLines, inlineContent)
}

@Composable
private fun mergedStyle(
    style: TextStyle,
    color: Color,
    fontSize: TextUnit,
    fontStyle: FontStyle?,
    fontWeight: FontWeight?,
    fontFamily: FontFamily?,
    letterSpacing: TextUnit,
    textDecoration: TextDecoration?,
    textAlign: TextAlign?,
    lineHeight: TextUnit,
): TextStyle {
    val content = LocalContentColor.current
    return style.merge(
        color = color.takeOrElse { style.color.takeOrElse { content } },
        fontSize = fontSize,
        fontWeight = fontWeight,
        textAlign = textAlign ?: TextAlign.Unspecified,
        lineHeight = lineHeight,
        fontFamily = fontFamily,
        textDecoration = textDecoration,
        fontStyle = fontStyle,
        letterSpacing = letterSpacing,
    )
}

@Composable
private fun Modifier.centeredInLine(style: TextStyle): Modifier {
    val wanted = style.lineHeightStyle
    if (style.lineHeight.isUnspecified || style.fontSize.isUnspecified || wanted == null) return this
    if (wanted.alignment != LineHeightStyle.Alignment.Center || wanted.trim != LineHeightStyle.Trim.None) return this
    val resolver = LocalFontFamilyResolver.current
    val font = remember(resolver, style.fontFamily, style.fontWeight, style.fontStyle) {
        val plain = TextStyle(
            fontSize = 100.sp, fontFamily = style.fontFamily, fontWeight = style.fontWeight, fontStyle = style.fontStyle,
        )
        val line = Paragraph("x", plain, Constraints(), Density(1f), resolver)
        LineShape(line.firstBaseline / 100f, line.height / 100f)
    }
    return layout { measurable, constraints ->
        val size = style.fontSize.toPx()
        val line = if (style.lineHeight.isEm) style.lineHeight.value * size else style.lineHeight.toPx()
        val placeable = measurable.measure(constraints)
        layout(placeable.width, placeable.height) { placeable.place(0, -font.tooLow(size, line).roundToInt()) }
    }
}

internal class LineShape(private val ascent: Float, private val height: Float) {
    fun tooLow(size: Float, lineHeight: Float): Float = (lineHeight - height * size) * (ascent / height - 0.5f)
}

private fun AnnotatedString.withoutPersianSpacing(runs: List<IntRange>): AnnotatedString {
    if (runs.isEmpty()) return this
    return AnnotatedString.Builder(this).apply {
        for (run in runs) addStyle(SpanStyle(letterSpacing = 0.sp), run.first, run.last + 1)
    }.toAnnotatedString()
}

internal fun persianRuns(text: String): List<IntRange> {
    if (text.none { it.code in 0x0600..0x06FF || it.code in 0xFB50..0xFEFC }) return emptyList()
    val runs = ArrayList<IntRange>()
    var start = 0
    var persian: Boolean? = null
    for (index in text.indices) {
        val script = Character.UnicodeScript.of(text[index].code)
        if (script == Character.UnicodeScript.COMMON || script == Character.UnicodeScript.INHERITED) continue
        val here = script == Character.UnicodeScript.ARABIC
        if (persian != null && here != persian) {
            if (persian) runs += start until index
            start = index
        }
        persian = here
    }
    if (persian == true) runs += start..text.lastIndex
    return runs
}
