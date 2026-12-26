// Home panel for the URnetwork engine: how many providers carry the connection, and where they are.
package com.uacspoofer.mobile.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.urnetwork.UrnetworkStatusStore
import com.uacspoofer.mobile.ui.theme.UacColors

@Composable
internal fun UrnetworkConnectDetails(accent: Color, modifier: Modifier = Modifier) {
    val status by UrnetworkStatusStore.status.collectAsStateWithLifecycle()
    val shape = RoundedCornerShape(20.dp)
    val font = homeLocalizedFont()
    Column(
        modifier
            .glassPanel(shape, UacColors.Surface, accent.copy(alpha = 0.5f), backing = ReportPanelBacking)
            .animateContentSize()
            .padding(horizontal = 14.dp, vertical = 11.dp),
        verticalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        Text(
            when {
                status.insufficient -> homeText("Today's data is used up", "حجم امروز تمام شده")
                status.added > 0 -> homeText("Connected through ${status.added} providers", "وصل از طریق ${status.added} ارائه‌دهنده")
                else -> homeText("Finding providers…", "در حال یافتن ارائه‌دهنده…")
            },
            color = if (status.insufficient) UacColors.ErrorRed else UacColors.TextPrimary,
            fontSize = 14.sp, fontWeight = FontWeight.Bold, fontFamily = font,
        )
        if (status.target > 0) {
            Text(
                homeText("Target ${status.target} · checking ${status.evaluating}", "هدف ${status.target} · در حال بررسی ${status.evaluating}"),
                color = UacColors.TextSecondary, fontSize = 11.sp, fontFamily = font,
            )
        }
        status.countries.take(5).forEach { c ->
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                Text(c.name.ifBlank { c.code.uppercase() }, color = UacColors.TextPrimary, fontSize = 11.5.sp, fontFamily = font)
                Text("${c.count}", color = UacColors.TextSecondary, fontSize = 11.5.sp, fontFamily = font)
            }
        }
        status.error?.let { Text(it, color = UacColors.ErrorRed, fontSize = 11.sp, fontFamily = font) }
    }
}
