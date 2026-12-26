package com.uacspoofer.mobile.ui

import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import com.uacspoofer.mobile.ui.theme.NeonTokens
import com.uacspoofer.mobile.ui.theme.neonDp

internal object HomeFit {
    val InsightLine = 1.6f.em

    const val SmallestText = 11f

    val InsightPad = 6.dp
    val InsightItemPad = 3.dp
    val TitleLift = 36.dp
    val ShortCardGap = 5.dp
    val ShortStatsGap = 3.dp

    private val SmallestButtonBox = 110.dp
    private val Title = 32.dp
    private val Status = 45.dp
    private val ShortSmallGaps = 8.dp

    fun isShort(innerHeight: Dp): Boolean = innerHeight < 520.dp

    fun insightValueSize(tokens: NeonTokens?): Float = 15f * (tokens?.insightValueSize ?: 13f) / 13f

    fun insightHeroSize(tokens: NeonTokens?): Float = insightValueSize(tokens) * 1.15f

    fun insightLabelSize(tokens: NeonTokens?): Float = SmallestText * (tokens?.insightLabelSize ?: 9f) / 9f

    fun insightDetailSize(tokens: NeonTokens?): Float = SmallestText * (tokens?.insightDetailSize ?: 8.5f) / 8.5f

    fun insightIcon(tokens: NeonTokens?): Dp = (tokens?.insightIcon ?: 21f).dp

    fun insightContent(tokens: NeonTokens?): Dp {
        val text = insightHeroSize(tokens) + maxOf(insightLabelSize(tokens), insightDetailSize(tokens))
        return (InsightPad + InsightItemPad) * 2 + maxOf((text * InsightLine.value).dp, insightIcon(tokens))
    }

    fun insightCard(tokens: NeonTokens?): Dp =
        maxOf((64f * (tokens?.insightHeight ?: 94f) / 94f).dp, insightContent(tokens))
    fun trafficCard(compact: Boolean, short: Boolean, tokens: NeonTokens?): Dp = when {
        tokens != null -> neonDp(compact, 104f, if (short) 84f else 92f, tokens.cardHeight)
        compact -> 76.dp
        else -> 88.dp
    }

    fun contentHeight(available: Dp, short: Boolean, tokens: NeonTokens?): Dp {
        if (!short) return available
        val needed = Title - TitleLift + SmallestButtonBox + Status + (tokens?.rowHeight ?: 44f).dp +
            ShortStatsGap + trafficCard(compact = true, short = true, tokens = tokens) +
            ShortCardGap + insightCard(tokens) + ShortSmallGaps
        return maxOf(available, needed)
    }
}
