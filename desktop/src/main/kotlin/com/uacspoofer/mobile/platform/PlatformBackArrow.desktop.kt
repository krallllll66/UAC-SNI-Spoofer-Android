package com.uacspoofer.mobile.platform

import androidx.activity.ComponentActivity
import androidx.activity.compose.LocalActivity
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.layout.layout
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import com.uacspoofer.mobile.ui.homeText
import com.uacspoofer.mobile.ui.theme.UacColors

private const val ROOM_FOR_ALL_DP = 396

private val INTO_GAP = 4.dp

private val LocalArrowIsAbove = staticCompositionLocalOf { false }

@Composable
internal fun PlatformBackArrow(modifier: Modifier = Modifier) {
    if (!LocalArrowIsAbove.current) Arrow(modifier)
}

@Composable
internal fun PlatformFullHeader(arrow: Boolean = true, inset: Dp = 0.dp, header: @Composable () -> Unit) {
    val above = LocalConfiguration.current.screenWidthDp < ROOM_FOR_ALL_DP
    Column {
        if (above && arrow) Arrow(Modifier.padding(start = inset + 6.dp, top = 6.dp, bottom = 6.dp))
        CompositionLocalProvider(LocalArrowIsAbove provides above, content = header)
    }
}

@Composable
private fun Arrow(modifier: Modifier) {
    val back = (LocalActivity.current as? ComponentActivity)?.backPress ?: return
    Box(
        modifier = modifier
            .layout { measurable, constraints ->
                val arrow = measurable.measure(constraints)
                val gap = INTO_GAP.roundToPx()
                layout(arrow.width - 2 * gap, arrow.height) { arrow.placeRelative(-gap, 0) }
            }
            .size(40.dp)
            .clip(CircleShape)
            .background(Color(0x99101C29))
            .border(1.dp, Color.White.copy(alpha = 0.08f), CircleShape)
            .clickable(role = Role.Button) { back.press() },
        contentAlignment = Alignment.Center,
    ) {
        Icon(
            Icons.AutoMirrored.Outlined.ArrowBack,
            contentDescription = homeText("Back", "برگشت"),
            tint = UacColors.TextPrimary,
            modifier = Modifier.size(22.dp),
        )
    }
}
