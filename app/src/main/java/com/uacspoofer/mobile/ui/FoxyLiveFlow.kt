package com.uacspoofer.mobile.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.ChevronLeft
import androidx.compose.material.icons.outlined.ExpandLess
import androidx.compose.material.icons.outlined.ExpandMore
import androidx.compose.material.icons.outlined.Route
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.foxy.FoxyStatusStore
import com.uacspoofer.mobile.ui.theme.UacColors
import kotlinx.coroutines.delay

private val FoxyFlowRunning = Color(0xFFFFB547)
private val FoxyFlowPending = Color(0xFF5B6B80)

private fun MiniStepState.flowColor(): Color = when (this) {
    MiniStepState.DONE -> UacColors.ConnectedGreen
    MiniStepState.RUNNING -> FoxyFlowRunning
    MiniStepState.FAILED -> UacColors.ErrorRed
    else -> FoxyFlowPending
}

/** Compact card that opens the live Foxy path (home + Foxy settings). */
@Composable
internal fun FoxyLiveFlowButton(accent: Color, modifier: Modifier = Modifier, onClick: () -> Unit) {
    val status by FoxyStatusStore.status.collectAsStateWithLifecycle()
    val done = status.index >= FoxyStatusStore.DONE_INDEX
    val dot = when {
        status.failed -> UacColors.ErrorRed
        done -> UacColors.ConnectedGreen
        status.startedAt > 0L -> FoxyFlowRunning
        else -> UacColors.TextSecondary
    }
    val shape = RoundedCornerShape(12.dp)
    Row(
        modifier = modifier
            .fillMaxWidth()
            .glassPanel(shape, UacColors.Surface, accent.copy(alpha = 0.28f))
            .clickable(onClick = onClick)
            .padding(horizontal = 12.dp, vertical = 11.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(Modifier.size(34.dp).background(accent.copy(alpha = 0.14f), CircleShape), contentAlignment = Alignment.Center) {
            Icon(Icons.Outlined.Route, null, tint = accent, modifier = Modifier.size(19.dp))
        }
        Spacer(Modifier.width(10.dp))
        Column(Modifier.weight(1f)) {
            Text(
                homeText("Live path", "مسیر زنده"),
                color = UacColors.TextPrimary,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                fontFamily = homeLocalizedFont(),
            )
            Text(
                status.detail.ifBlank { homeText("Every step of the Foxy connect, live", "همهٔ مراحل اتصال Foxy، زنده") },
                color = UacColors.TextSecondary,
                fontSize = 11.5.sp,
                fontFamily = homeLocalizedFont(),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Box(Modifier.size(8.dp).background(dot, CircleShape))
        Spacer(Modifier.width(8.dp))
        Icon(Icons.Outlined.ChevronLeft, null, tint = UacColors.TextSecondary, modifier = Modifier.size(18.dp))
    }
}

@Composable
internal fun FoxyLiveFlowDialog(visible: Boolean, onDismissRequest: () -> Unit) {
    AnimatedHomeMetricDialog(
        visible = visible,
        title = homeText("Live path · Foxy", "مسیر زنده · Foxy"),
        subtitle = homeText("The connect process, step by step", "فرایند اتصال، مرحله به مرحله"),
        icon = Icons.Outlined.Route,
        onDismissRequest = onDismissRequest,
        expanded = true,
        panelModifier = Modifier.fillMaxWidth().fillMaxHeight(0.9f),
    ) {
        if (visible) FoxyLiveFlowContent()
    }
}

@Composable
private fun FoxyLiveFlowContent() {
    val status by FoxyStatusStore.status.collectAsStateWithLifecycle()
    val country by FoxyStatusStore.country.collectAsStateWithLifecycle()
    val done = status.index >= FoxyStatusStore.DONE_INDEX
    var now by remember { mutableLongStateOf(System.currentTimeMillis()) }
    val running = status.startedAt > 0L && !done && !status.failed
    LaunchedEffect(running) {
        while (running) {
            now = System.currentTimeMillis()
            delay(1_000L)
        }
    }
    val steps = ConnectProgressModel.foxySteps(status.index, status.failed)
    val font = homeLocalizedFont()
    Column(
        Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(bottom = 12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        val elapsed = if (status.startedAt > 0L) ((now - status.startedAt) / 1000L).coerceAtLeast(0L) else 0L
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(
                homeText("Elapsed", "زمان") + ": " + (if (status.startedAt > 0L) "${elapsed}s" else "–"),
                color = UacColors.TextSecondary, fontSize = 12.sp, fontFamily = font,
            )
            Text(
                homeText("Country", "کشور") + ": " + country.ifBlank { "–" },
                color = UacColors.TextSecondary, fontSize = 12.sp, fontFamily = font,
            )
        }
        if (status.startedAt <= 0L) {
            Text(
                homeText("Connect with Foxy to see the live path.", "برای دیدن مسیر زنده، با Foxy وصل شو."),
                color = UacColors.TextSecondary, fontSize = 12.5.sp, fontFamily = font,
                modifier = Modifier.padding(vertical = 8.dp),
            )
        }
        steps.forEachIndexed { i, step ->
            val color = step.state.flowColor()
            Row(Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
                Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.width(22.dp)) {
                    Box(Modifier.size(12.dp).background(color, CircleShape))
                    if (i < steps.lastIndex) {
                        Box(Modifier.width(2.dp).height(18.dp).background(color.copy(alpha = 0.45f)))
                    }
                }
                Spacer(Modifier.width(10.dp))
                Text(
                    homeText(step.english, step.persian),
                    color = if (step.state == MiniStepState.PENDING) UacColors.TextSecondary else UacColors.TextPrimary,
                    fontSize = 14.sp,
                    fontWeight = if (step.state == MiniStepState.RUNNING) FontWeight.SemiBold else FontWeight.Normal,
                    fontFamily = font,
                )
            }
        }
        if (status.failed && status.detail.isNotBlank()) {
            Text(status.detail, color = UacColors.ErrorRed, fontSize = 12.sp, fontFamily = font,
                modifier = Modifier.padding(top = 8.dp))
        }
        if (status.log.isNotEmpty()) {
            Spacer(Modifier.height(8.dp))
            Text(
                homeText("Report", "گزارش"),
                color = UacColors.TextPrimary, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, fontFamily = font,
            )
            status.log.asReversed().forEach { line ->
                Text("• $line", color = UacColors.TextSecondary, fontSize = 11.5.sp, fontFamily = font)
            }
        }
    }
}

/** Inline connection report for Foxy, laid out like the Direct and PoW reports on the home page. */
@Composable
internal fun FoxyConnectDetails(accent: Color, connecting: Boolean, modifier: Modifier = Modifier) {
    val status by FoxyStatusStore.status.collectAsStateWithLifecycle()
    var expanded by remember { mutableStateOf(true) }
    LaunchedEffect(connecting) { if (!connecting) expanded = false }
    val steps = ConnectProgressModel.foxySteps(status.index, status.failed)
    val shape = RoundedCornerShape(20.dp)
    val font = homeLocalizedFont()
    Column(
        modifier
            .glassPanel(shape, UacColors.Surface, accent.copy(alpha = 0.5f), backing = ReportPanelBacking)
            .animateContentSize(),
    ) {
        Row(
            Modifier.fillMaxWidth().clickable { expanded = !expanded }.padding(horizontal = 14.dp, vertical = 11.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(Icons.Outlined.Route, null, tint = accent, modifier = Modifier.size(20.dp))
            Spacer(Modifier.width(8.dp))
            Text(
                homeText("Connection details", "جزئیات اتصال"),
                Modifier.weight(1f), color = UacColors.TextPrimary, fontSize = 14.sp, fontWeight = FontWeight.Bold,
            )
            Icon(
                if (expanded) Icons.Outlined.ExpandLess else Icons.Outlined.ExpandMore,
                null, tint = UacColors.TextSecondary, modifier = Modifier.size(22.dp),
            )
        }
        if (expanded) {
            // Top: only the stages the connection has passed through (plain rows, no rings).
            Column(Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 4.dp), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                steps.forEach { step ->
                    val dot = when (step.state) {
                        MiniStepState.DONE -> themeDoneColor()
                        MiniStepState.RUNNING -> themeProgressColor()
                        MiniStepState.FAILED -> UacColors.ErrorRed
                        else -> FoxyFlowPending
                    }
                    Row(
                        Modifier.fillMaxWidth().padding(vertical = 5.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(9.dp),
                    ) {
                        PulseDot(dot, step.state == MiniStepState.RUNNING)
                        Column(Modifier.weight(1f)) {
                            Text(homeText(step.english, step.persian), color = UacColors.TextPrimary,
                                fontSize = 12.sp, fontWeight = FontWeight.Medium, fontFamily = font)
                            if (step.state == MiniStepState.RUNNING && step.detail.isNotBlank()) {
                                Text(step.detail, color = UacColors.TextSecondary, fontSize = 11.sp, fontFamily = font)
                            }
                        }
                        if (step.state == MiniStepState.DONE) {
                            Text(homeText("Done", "انجام شد"), color = UacColors.ConnectedGreen, fontSize = 10.sp, fontFamily = font)
                        }
                    }
                }
            }
            val last = status.log.lastOrNull()
            if (last != null) {
                Text(
                    last, Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 8.dp),
                    color = UacColors.TextSecondary, fontSize = 10.5.sp, maxLines = 2, overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }
}
