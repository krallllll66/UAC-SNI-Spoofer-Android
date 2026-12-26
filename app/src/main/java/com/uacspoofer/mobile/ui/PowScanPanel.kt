package com.uacspoofer.mobile.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.Check
import androidx.compose.material.icons.rounded.Close
import androidx.compose.material.icons.rounded.ExpandLess
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.pow.PowAutoPath
import com.uacspoofer.mobile.engine.pow.PowAutoRoute
import com.uacspoofer.mobile.engine.pow.PowAutoState
import com.uacspoofer.mobile.engine.pow.PowCoreConfig
import com.uacspoofer.mobile.engine.pow.PowRegions
import com.uacspoofer.mobile.engine.pow.PowScanOutcome
import com.uacspoofer.mobile.engine.pow.PowScanProgress
import com.uacspoofer.mobile.engine.pow.PowScanResult
import com.uacspoofer.mobile.engine.pow.PowScanState
import com.uacspoofer.mobile.engine.pow.PowScanStore
import com.uacspoofer.mobile.engine.pow.PowStatusStore
import com.uacspoofer.mobile.ui.theme.UacColors
import java.util.Locale

private enum class ScanFilter { ALL, GOOD, FAILED }

private val PowAutoPath.title: String
    get() = when (this) {
        PowAutoPath.H2_V4 -> "H2 · IPv4"
        PowAutoPath.H2_V6 -> "H2 · IPv6"
        PowAutoPath.H3_V4 -> PowCoreConfig.H3_STUN_LABEL
        PowAutoPath.XHOPE -> PowCoreConfig.XHOPE_LABEL
        PowAutoPath.WIREGUARD_C6 -> PowCoreConfig.WIREGUARD_C6_LABEL
    }

private val PowAutoPath.badge: String
    get() = when (this) {
        PowAutoPath.H2_V4, PowAutoPath.H2_V6 -> "H2"
        PowAutoPath.H3_V4 -> "H3"
        PowAutoPath.XHOPE -> "XH"
        PowAutoPath.WIREGUARD_C6 -> "C6"
    }

private val PowAutoPath.tint: Color
    get() = when (this) {
        PowAutoPath.H2_V4 -> UacColors.ConnectingCyan
        PowAutoPath.H2_V6 -> UacColors.DisconnectedBlue
        PowAutoPath.H3_V4 -> Color(0xFFB18CFF)
        PowAutoPath.XHOPE -> Color(0xFFFFB44A)
        PowAutoPath.WIREGUARD_C6 -> Color(0xFF4ADE9C)
    }

internal object PowSummaryState {
    var seconds by mutableStateOf<Long?>(null)
}

@Composable
internal fun PowScanBoard(routes: List<PowAutoRoute>, step: String, font: FontFamily?) {
    val scan by PowScanStore.state.collectAsStateWithLifecycle()
    var details by remember { mutableStateOf(false) }
    val turn by animateFloatAsState(if (details) 180f else 0f, UacMotion.standard(), label = "pow-scan-chevron")
    Column(Modifier.fillMaxWidth().animateContentSize(UacMotion.size), verticalArrangement = Arrangement.spacedBy(5.dp)) {
        if (details) {
            ScanDetails(scan, font)
        } else {
            routes.forEach { route -> ScanLane(route, scan, font) }
            if (step.isNotBlank() && routes.any { it.state.active }) {
                Text(
                    homeLatinDigits(step), color = UacColors.TextPrimary, fontSize = 11.5.sp, fontFamily = font,
                    maxLines = 1, overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
                )
            }
        }
        Row(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(11.dp))
                .background(Color.White.copy(alpha = 0.05f))
                .clickable(role = Role.Button) { details = !details }
                .padding(horizontal = 11.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                if (details) homeText("Back to routes", "برگشت به مسیرها") else homeText("Live details", "جزئیات زنده"),
                color = UacColors.TextPrimary, fontSize = 12.sp, fontFamily = font, fontWeight = FontWeight.Medium,
                modifier = Modifier.weight(1f),
            )
            Text(
                homeText("${scan.checked} addresses checked", "${scan.checked} آدرس بررسی شد"),
                color = UacColors.TextSecondary, fontSize = 11.sp, fontFamily = font, maxLines = 1,
            )
            Icon(
                Icons.Rounded.ExpandLess, null, tint = UacColors.TextSecondary,
                modifier = Modifier.size(16.dp).rotate(turn),
            )
        }
    }
}

@Composable
private fun ScanLane(route: PowAutoRoute, scan: PowScanState, font: FontFamily?) {
    val progress = scan.lanes[route.path] ?: PowScanProgress()
    val proven = route.state.active || route.state == PowAutoState.AVAILABLE
    val idle = route.state == PowAutoState.SKIPPED || route.state == PowAutoState.STOPPED ||
        route.state == PowAutoState.WAITING
    val tint = if (idle) UacColors.TextSecondary else route.path.tint
    val stateColor = when {
        proven -> UacColors.ConnectedGreen
        route.state == PowAutoState.FAILED -> UacColors.ErrorRed
        idle -> UacColors.TextSecondary
        else -> UacColors.ConnectingCyan
    }
    val glow by animateColorAsState(
        if (proven) UacColors.ConnectedGreen else Color.Transparent, tween(400), label = "pow-lane-glow",
    )
    val fraction by animateFloatAsState(
        when {
            proven -> 1f
            progress.total == 0 -> 0f
            else -> progress.checked.toFloat() / progress.total
        },
        tween(350, easing = FastOutSlowInEasing), label = "pow-lane-progress",
    )
    val peer = if (route.state == PowAutoState.TESTING) progress.current.ifBlank { route.peer } else route.peer
    val latency = if (proven) scan.latency(route.path, route.peer) else null
    val shape = RoundedCornerShape(13.dp)
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    Column(
        Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(Color.White.copy(alpha = 0.04f))
            .background(glow.copy(alpha = glow.alpha * 0.08f))
            .border(1.dp, glow.copy(alpha = glow.alpha * 0.40f), shape)
            .padding(horizontal = 9.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
            Box(
                Modifier.size(30.dp).background(tint.copy(alpha = 0.16f), RoundedCornerShape(9.dp)),
                contentAlignment = Alignment.Center,
            ) {
                Text(route.path.badge, color = tint, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
            Column(Modifier.weight(1f)) {
                Text(
                    homeLatinDigits(homeLtr(route.path.title)), color = UacColors.TextPrimary, fontSize = 12.5.sp, lineHeight = 17.sp,
                    fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                Text(
                    homeLatinDigits(if (peer.isBlank()) "–" else homeLtr(peer)), color = UacColors.TextSecondary, fontSize = 10.5.sp,
                    lineHeight = 15.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    laneLabel(route.state), color = stateColor, fontSize = 11.sp, lineHeight = 17.sp,
                    fontFamily = font, fontWeight = FontWeight.Medium, maxLines = 1,
                )
                val count = when {
                    latency != null -> "$latency ms"
                    progress.total > 0 -> "${progress.checked} / ${progress.total}"
                    else -> ""
                }
                Text(homeLatinDigits(homeLtr(count)), color = UacColors.TextSecondary, fontSize = 10.5.sp, lineHeight = 15.sp, maxLines = 1)
            }
        }
        Box(
            Modifier.fillMaxWidth().height(3.dp).drawBehind {
                val radius = CornerRadius(size.height / 2f)
                drawRoundRect(Color.White.copy(alpha = 0.08f), cornerRadius = radius)
                val width = size.width * fraction.coerceIn(0f, 1f)
                if (width > 0f) {
                    drawRoundRect(
                        if (proven) UacColors.ConnectedGreen else tint,
                        topLeft = Offset(if (rtl) size.width - width else 0f, 0f),
                        size = Size(width, size.height),
                        cornerRadius = radius,
                    )
                }
            },
        )
    }
}

@Composable
private fun laneLabel(state: PowAutoState): String = when (state) {
    PowAutoState.WAITING -> homeText("Waiting", "در انتظار")
    PowAutoState.TESTING -> homeText("Scanning", "در حال اسکن")
    PowAutoState.VALIDATING -> homeText("Checking traffic", "بررسی عبور ترافیک")
    PowAutoState.AVAILABLE -> homeText("Backup ready", "جایگزین آماده")
    PowAutoState.CARRYING -> homeText("Testing with Psiphon", "آزمایش با سایفون")
    PowAutoState.SELECTED -> homeText("Selected", "انتخاب شد")
    PowAutoState.FAILED -> homeText("No route found", "مسیری پیدا نشد")
    PowAutoState.SKIPPED -> homeText("Not on this network", "این شبکه ندارد")
    PowAutoState.STOPPED -> homeText("Stopped", "متوقف شد")
}

@Composable
private fun ScanDetails(scan: PowScanState, font: FontFamily?) {
    var filter by remember { mutableStateOf(ScanFilter.ALL) }
    val rows = remember(scan.results, filter) {
        when (filter) {
            ScanFilter.ALL -> scan.results
            ScanFilter.GOOD -> scan.results.filter { it.outcome == PowScanOutcome.OK }
            ScanFilter.FAILED -> scan.results.filter { it.outcome != PowScanOutcome.OK }
        }
    }
    val list = rememberLazyListState()
    // Follow new results only while the reader is at the top.
    LaunchedEffect(rows.firstOrNull()?.id) {
        if (list.firstVisibleItemIndex <= 12 && !list.isScrollInProgress) list.scrollToItem(0)
    }
    Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        ScanChip(homeText("All", "همه"), filter == ScanFilter.ALL, font) { filter = ScanFilter.ALL }
        ScanChip(homeText("Good", "موفق"), filter == ScanFilter.GOOD, font) { filter = ScanFilter.GOOD }
        ScanChip(homeText("Failed", "ناموفق"), filter == ScanFilter.FAILED, font) { filter = ScanFilter.FAILED }
    }
    LazyColumn(Modifier.fillMaxWidth().height(192.dp), state = list) {
        if (rows.isEmpty()) {
            item {
                Text(
                    homeText("No results yet", "هنوز نتیجه‌ای نرسیده"), color = UacColors.TextSecondary,
                    fontSize = 11.5.sp, fontFamily = font, textAlign = TextAlign.Center,
                    modifier = Modifier.fillMaxWidth().padding(vertical = 24.dp),
                )
            }
        }
        items(rows, key = PowScanResult::id) { row -> ScanResultLine(row, font) }
    }
}

@Composable
private fun ScanChip(label: String, selected: Boolean, font: FontFamily?, onClick: () -> Unit) {
    val color = if (selected) UacColors.ConnectingCyan else UacColors.TextSecondary
    Text(
        label, color = color, fontSize = 11.sp, fontFamily = font,
        modifier = Modifier
            .clip(CircleShape)
            .background(color.copy(alpha = if (selected) 0.16f else 0.08f))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 5.dp),
    )
}

@Composable
private fun ScanResultLine(row: PowScanResult, font: FontFamily?) {
    val good = row.outcome == PowScanOutcome.OK
    val color = if (good) UacColors.ConnectedGreen else UacColors.ErrorRed
    Row(
        Modifier.fillMaxWidth().padding(vertical = 5.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(9.dp),
    ) {
        Box(Modifier.size(20.dp).background(color.copy(alpha = 0.14f), CircleShape), contentAlignment = Alignment.Center) {
            Icon(
                if (good) Icons.Rounded.Check else Icons.Rounded.Close, null,
                tint = color, modifier = Modifier.size(12.dp),
            )
        }
        Column(Modifier.weight(1f)) {
            Text(
                outcomeLabel(row), color = UacColors.TextPrimary, fontSize = 11.5.sp, lineHeight = 16.sp,
                fontFamily = font, maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
            Text(
                homeLatinDigits(homeLtr(row.peer)), color = UacColors.TextSecondary, fontSize = 10.5.sp, lineHeight = 14.sp,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
            )
        }
        Column(horizontalAlignment = Alignment.End) {
            Text(
                homeLatinDigits(homeLtr(if (row.path == PowAutoPath.H3_V4) "H3 Scout" else row.path.title)),
                color = row.path.tint, fontSize = 10.sp, lineHeight = 14.sp, maxLines = 1,
            )
            if (good) {
                Text(homeLatinDigits(homeLtr("${row.millis} ms")), color = UacColors.TextSecondary, fontSize = 10.sp, lineHeight = 14.sp)
            }
        }
    }
}

@Composable
private fun outcomeLabel(row: PowScanResult): String = when (row.outcome) {
    PowScanOutcome.OK -> if (row.path == PowAutoPath.XHOPE) {
        homeText("First layer answered", "لایهٔ اول جواب داد")
    } else homeText("Healthy, traffic passed", "سالم است و ترافیک عبور کرد")
    PowScanOutcome.TIMEOUT -> homeText("No answer", "پاسخی نرسید")
    PowScanOutcome.REJECTED -> homeText("Server refused the request", "سرور درخواست را رد کرد")
    PowScanOutcome.NO_DATA -> homeText("Connected, but no data passed", "وصل شد ولی داده عبور نکرد")
    PowScanOutcome.TLS -> homeText("Secure handshake failed", "اتصال امن کامل نشد")
    PowScanOutcome.UNREACHABLE -> homeText("No path on this network", "این شبکه به آن راه ندارد")
    PowScanOutcome.CLOSED -> homeText("Connection was closed", "اتصال قطع شد")
}

@Composable
internal fun PowConnectedSummary(seconds: Long, paint: ConnectPanelPaint, modifier: Modifier = Modifier) {
    val routes by PowStatusStore.autoRoutes.collectAsStateWithLifecycle()
    val status by PowStatusStore.status.collectAsStateWithLifecycle()
    val font = homeLocalizedFont()
    val route = routes.firstOrNull { it.state.active }?.path?.title ?: status.outerLabel.ifBlank { "PoW" }
    val locale = if (LocalHomePersian.current) Locale("fa") else Locale.ENGLISH
    val country = PowRegions.name(status.exitRegion, locale)
    val shape = RoundedCornerShape(18.dp)
    Column(
        modifier
            .fillMaxWidth()
            .clip(shape)
            .background(paint.background)
            .border(1.dp, UacColors.ConnectedGreen.copy(alpha = 0.55f), shape)
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            Box(
                Modifier.size(26.dp).background(UacColors.ConnectedGreen.copy(alpha = 0.16f), CircleShape),
                contentAlignment = Alignment.Center,
            ) {
                Icon(Icons.Rounded.Check, null, tint = UacColors.ConnectedGreen, modifier = Modifier.size(16.dp))
            }
            Text(
                homeText("Connected", "وصل شد"), color = UacColors.TextPrimary, fontSize = 15.sp,
                fontWeight = FontWeight.SemiBold, fontFamily = font,
            )
        }
        Row(horizontalArrangement = Arrangement.spacedBy(7.dp)) {
            SummaryCell(homeLtr(route), homeText("Route", "مسیر"), null, font, Modifier.weight(1f))
            if (country.isNotBlank()) {
                SummaryCell(country, homeText("Country", "کشور"), font, font, Modifier.weight(1f))
            }
            SummaryCell(
                homeText("$seconds s", "$seconds ثانیه"), homeText("Connect time", "زمان اتصال"),
                font, font, Modifier.weight(1f),
            )
        }
    }
}

@Composable
private fun SummaryCell(value: String, label: String, valueFont: FontFamily?, font: FontFamily?, modifier: Modifier) {
    Column(
        modifier
            .background(Color.White.copy(alpha = 0.05f), RoundedCornerShape(12.dp))
            .padding(horizontal = 4.dp, vertical = 6.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(
            value, color = UacColors.TextPrimary, fontSize = 12.5.sp, fontWeight = FontWeight.SemiBold,
            fontFamily = valueFont, maxLines = 1, overflow = TextOverflow.Ellipsis,
        )
        Text(label, color = UacColors.TextSecondary, fontSize = 10.5.sp, fontFamily = font, maxLines = 1)
    }
}
