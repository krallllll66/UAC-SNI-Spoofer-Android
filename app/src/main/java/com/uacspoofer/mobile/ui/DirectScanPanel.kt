// UAC Direct Core
// Copyright (c) 2026 Floxu1 (behroozuac) - UAC-authored contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Third-party rights and attributions are preserved.

package com.uacspoofer.mobile.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.engine.direct.DirectLane
import com.uacspoofer.mobile.engine.direct.DirectLaneState
import com.uacspoofer.mobile.engine.direct.DirectScanOutcome
import com.uacspoofer.mobile.engine.direct.DirectScanResult
import com.uacspoofer.mobile.engine.direct.DirectScanState
import com.uacspoofer.mobile.engine.direct.DirectTransport
import com.uacspoofer.mobile.ui.theme.UacColors

internal enum class DirectScanFilter { ALL, GOOD, FAILED }

private val DirectTransport.title: String
    get() = when (this) {
        DirectTransport.H2_V4 -> "H2 · IPv4"
        DirectTransport.H2_V6 -> "H2 · IPv6"
        DirectTransport.H3_SCOUT -> "H3 Scout"
        DirectTransport.XHOPE, DirectTransport.WIREGUARD_C6 -> label
    }

private val DirectTransport.badge: String
    get() = when (this) {
        DirectTransport.H2_V4, DirectTransport.H2_V6 -> "H2"
        DirectTransport.H3_SCOUT -> "H3"
        DirectTransport.XHOPE -> "XH"
        DirectTransport.WIREGUARD_C6 -> "C6"
    }

internal fun LazyListScope.directLanes(
    scan: DirectScanState,
    connecting: Boolean,
    checkingExit: Boolean,
    font: FontFamily?,
    accent: Color,
) {
    item("lanes") {
        Column(
            Modifier
                .fillMaxWidth()
                .background(UacColors.TextPrimary.copy(alpha = 0.04f), RoundedCornerShape(14.dp))
                .padding(horizontal = 11.dp, vertical = 2.dp),
        ) {
            DirectTransport.entries.forEachIndexed { index, transport ->
                if (index > 0) Box(Modifier.fillMaxWidth().height(1.dp).background(UacColors.Divider.copy(alpha = 0.5f)))
                DirectLaneRow(transport, scan.lanes[transport] ?: DirectLane(), connecting, checkingExit, font, accent)
            }
        }
    }
}

@Composable
private fun DirectLaneRow(
    transport: DirectTransport,
    lane: DirectLane,
    connecting: Boolean,
    checkingExit: Boolean,
    font: FontFamily?,
    accent: Color,
) {
    // The core has ended, so nothing is being scanned any more.
    val state = if (!connecting && lane.state == DirectLaneState.TESTING) DirectLaneState.STOPPED else lane.state
    val proven = state == DirectLaneState.SELECTED || state == DirectLaneState.AVAILABLE || state == DirectLaneState.VALIDATING
    val color by animateColorAsState(
        when {
            state == DirectLaneState.SELECTED && !checkingExit -> UacColors.ConnectedGreen
            state == DirectLaneState.FAILED -> UacColors.ErrorRed
            proven || state == DirectLaneState.TESTING -> accent
            else -> UacColors.TextSecondary
        },
        tween(350), label = "direct-lane-color",
    )
    val fraction by animateFloatAsState(
        when {
            proven -> 1f
            lane.total == 0 -> 0f
            else -> lane.checked.toFloat() / lane.total
        },
        tween(350, easing = FastOutSlowInEasing), label = "direct-lane-progress",
    )
    Row(
        Modifier.fillMaxWidth().padding(vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp),
    ) {
        Box(
            Modifier.size(32.dp).drawBehind {
                val line = 2.5.dp.toPx()
                val box = Size(size.width - line, size.height - line)
                val corner = Offset(line / 2f, line / 2f)
                drawArc(color.copy(alpha = 0.16f), 0f, 360f, false, corner, box, style = Stroke(line))
                if (fraction > 0f) {
                    drawArc(
                        color, -90f, 360f * fraction.coerceAtMost(1f), false, corner, box,
                        style = Stroke(line, cap = StrokeCap.Round),
                    )
                }
            },
            contentAlignment = Alignment.Center,
        ) {
            if (state == DirectLaneState.SELECTED && !checkingExit) {
                Icon(Icons.Rounded.Check, null, tint = color, modifier = Modifier.size(16.dp))
            } else {
                Text(transport.badge, color = color, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
        }
        Column(Modifier.weight(1f)) {
            Text(
                homeLtr(transport.title), color = UacColors.TextPrimary, fontSize = 12.5.sp, lineHeight = 17.sp,
                fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            val address = if (state == DirectLaneState.TESTING) lane.current else lane.route
            Text(
                address?.let(::homeLtr) ?: "–", color = UacColors.TextSecondary, fontSize = 10.5.sp,
                lineHeight = 15.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(
                when (state) {
                    DirectLaneState.WAITING -> homeText("Waiting", "در انتظار")
                    DirectLaneState.TESTING -> homeText("Scanning", "در حال اسکن")
                    DirectLaneState.AVAILABLE -> homeText("Ready", "آماده")
                    DirectLaneState.VALIDATING -> homeText("Testing data", "بررسی انتقال داده")
                    DirectLaneState.SELECTED ->
                        if (checkingExit) homeText("Checking exit", "بررسی خروجی") else homeText("Selected", "انتخاب شد")
                    DirectLaneState.FAILED -> homeText("No route found", "مسیری پیدا نشد")
                    DirectLaneState.SKIPPED -> homeText("Not on this network", "این شبکه ندارد")
                    DirectLaneState.STOPPED -> homeText("Stopped", "متوقف شد")
                },
                color = color, fontSize = 11.sp, lineHeight = 17.sp, fontFamily = font,
                fontWeight = FontWeight.Medium, maxLines = 1,
            )
            val count = when {
                proven && lane.latencyMs != null -> "${lane.latencyMs} ms"
                lane.total > 0 -> "${lane.checked} / ${lane.total}"
                else -> ""
            }
            Text(homeLtr(count), color = UacColors.TextSecondary, fontSize = 10.5.sp, lineHeight = 15.sp, maxLines = 1)
        }
    }
}

internal fun LazyListScope.directScanResults(
    results: List<DirectScanResult>,
    filter: DirectScanFilter,
    onFilter: (DirectScanFilter) -> Unit,
    font: FontFamily?,
    accent: Color,
) {
    item("filters") {
        Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            DirectChip(homeText("All", "همه"), filter == DirectScanFilter.ALL, font, accent) { onFilter(DirectScanFilter.ALL) }
            DirectChip(homeText("Good", "موفق"), filter == DirectScanFilter.GOOD, font, accent) { onFilter(DirectScanFilter.GOOD) }
            DirectChip(homeText("Failed", "ناموفق"), filter == DirectScanFilter.FAILED, font, accent) { onFilter(DirectScanFilter.FAILED) }
        }
    }
    if (results.isEmpty()) {
        item("no-results") {
            Text(
                homeText("No results yet", "هنوز نتیجه‌ای نرسیده"), color = UacColors.TextSecondary,
                fontSize = 11.5.sp, fontFamily = font, textAlign = TextAlign.Center,
                modifier = Modifier.fillMaxWidth().padding(vertical = 22.dp),
            )
        }
    }
    items(results, key = DirectScanResult::id) { row -> DirectResultLine(row, font, accent) }
}

@Composable
private fun DirectChip(label: String, selected: Boolean, font: FontFamily?, accent: Color, onClick: () -> Unit) {
    val color = if (selected) accent else UacColors.TextSecondary
    Text(
        label, color = color, fontSize = 11.sp, fontFamily = font,
        modifier = Modifier
            .clip(CircleShape)
            .background(color.copy(alpha = if (selected) 0.15f else 0.07f))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 5.dp),
    )
}

@Composable
private fun DirectResultLine(row: DirectScanResult, font: FontFamily?, accent: Color) {
    val good = row.outcome == DirectScanOutcome.OK
    val color = if (good) UacColors.ConnectedGreen else UacColors.ErrorRed
    Row(
        Modifier.fillMaxWidth().padding(vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp),
    ) {
        Icon(
            if (good) Icons.Rounded.Check else Icons.Rounded.Close, null,
            tint = color, modifier = Modifier.size(15.dp),
        )
        Column(Modifier.weight(1f)) {
            Text(
                when (row.outcome) {
                    DirectScanOutcome.OK ->
                        if (row.transport == DirectTransport.XHOPE) homeText("Second layer answered", "لایهٔ دوم جواب داد")
                        else homeText("Healthy, answered DNS", "سالم است و جواب داد")
                    DirectScanOutcome.TIMEOUT -> homeText("No answer", "پاسخی نرسید")
                    DirectScanOutcome.REJECTED -> homeText("Server refused the request", "سرور درخواست را رد کرد")
                    DirectScanOutcome.NO_DATA -> homeText("Connected, but no data passed", "وصل شد ولی داده عبور نکرد")
                    DirectScanOutcome.NO_RELAY -> homeText("Second layer did not answer", "لایهٔ دوم جواب نداد")
                    DirectScanOutcome.NO_TUNNEL -> homeText("WireGuard or HTTPS check failed", "آزمون وایرگارد یا HTTPS ناموفق بود")
                    DirectScanOutcome.TLS -> homeText("Secure handshake failed", "اتصال امن کامل نشد")
                    DirectScanOutcome.UNREACHABLE -> homeText("No path on this network", "این شبکه به آن راه ندارد")
                    DirectScanOutcome.CLOSED -> homeText("Connection was closed", "اتصال قطع شد")
                },
                color = UacColors.TextPrimary, fontSize = 11.5.sp, lineHeight = 16.sp,
                fontFamily = font, maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            Text(
                homeLtr(row.peer), color = UacColors.TextSecondary, fontSize = 10.5.sp, lineHeight = 14.sp,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(homeLtr(row.transport.title), color = accent, fontSize = 10.sp, lineHeight = 14.sp, maxLines = 1)
            if (good) {
                Text(homeLtr("${row.millis} ms"), color = UacColors.TextSecondary, fontSize = 10.sp, lineHeight = 14.sp)
            }
        }
    }
}

@Composable
internal fun DirectScanFooter(checked: Int, open: Boolean, font: FontFamily?, accent: Color, onToggle: () -> Unit) {
    val turn by animateFloatAsState(if (open) 180f else 0f, UacMotion.standard(), label = "direct-footer-arrow")
    Row(
        Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .clip(RoundedCornerShape(12.dp))
            .background(accent.copy(alpha = 0.08f))
            .clickable(role = Role.Button, onClick = onToggle)
            .padding(horizontal = 11.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            if (open) homeText("Back to routes", "برگشت به مسیرها") else homeText("Live details", "جزئیات زنده"),
            color = accent, fontSize = 12.sp, fontFamily = font, fontWeight = FontWeight.Medium,
            modifier = Modifier.weight(1f),
        )
        Text(
            homeText("$checked addresses checked", "$checked آدرس بررسی شد"),
            color = UacColors.TextSecondary, fontSize = 11.sp, fontFamily = font, maxLines = 1,
        )
        Icon(
            Icons.Rounded.ExpandLess, null, tint = accent,
            modifier = Modifier.size(16.dp).rotate(turn),
        )
    }
}
