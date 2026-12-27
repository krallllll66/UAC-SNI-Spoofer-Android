package com.uacspoofer.mobile.ui

import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.ContentTransform
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.LayoutDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.engine.tor.TorLane
import com.uacspoofer.mobile.engine.tor.TorLaneState
import com.uacspoofer.mobile.engine.tor.TorLanes
import com.uacspoofer.mobile.engine.tor.TorLiveFlow
import com.uacspoofer.mobile.engine.tor.TorTransport
import com.uacspoofer.mobile.ui.theme.UacColors

private val TorTransport.tint: Color
    get() = when (this) {
        TorTransport.WEBTUNNEL -> UacColors.ConnectingCyan
        TorTransport.SNOWFLAKE -> Color(0xFFB18CFF)
        TorTransport.OBFS4 -> Color(0xFFFFB44A)
    }

@Composable
internal fun TorLaneBoard(lanes: List<TorLane>, step: String, font: FontFamily?) {
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(5.dp)) {
        lanes.forEach { lane -> TorLaneRow(lane, font) }
        if (step.isNotBlank()) {
            Text(
                homeLatinDigits(step), color = UacColors.TextPrimary, fontSize = 11.5.sp, fontFamily = font,
                maxLines = 1, overflow = TextOverflow.Ellipsis,
                modifier = Modifier.padding(horizontal = 4.dp, vertical = 1.dp),
            )
        }
    }
}

@Composable
private fun TorLaneRow(lane: TorLane, font: FontFamily?) {
    val proven = lane.state == TorLaneState.SELECTED || lane.state == TorLaneState.ANSWERED
    val idle = lane.state == TorLaneState.EMPTY || lane.state == TorLaneState.STOPPED ||
        lane.state == TorLaneState.WAITING
    val tint = if (idle) UacColors.TextSecondary else lane.kind.tint
    val stateColor = when {
        proven -> UacColors.ConnectedGreen
        lane.state == TorLaneState.FAILED -> UacColors.ErrorRed
        idle -> UacColors.TextSecondary
        else -> UacColors.ConnectingCyan
    }
    val glow by animateColorAsState(
        if (lane.state == TorLaneState.SELECTED) UacColors.ConnectedGreen else Color.Transparent,
        tween(400), label = "tor-lane-glow",
    )
    val fraction by animateFloatAsState(
        when {
            proven -> 1f
            lane.total == 0 -> 0f
            else -> lane.tried.toFloat() / lane.total
        },
        tween(350, easing = FastOutSlowInEasing), label = "tor-lane-progress",
    )
    val shape = RoundedCornerShape(13.dp)
    val rtl = LocalLayoutDirection.current == LayoutDirection.Rtl
    val second = when {
        lane.note.isNotBlank() && (lane.state == TorLaneState.TRYING || lane.state == TorLaneState.WAITING) ->
            torLaneNote(lane.note)
        lane.peer.isNotBlank() -> lane.peer
        else -> "–"
    }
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
                Text(lane.kind.badge, color = tint, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
            Column(Modifier.weight(1f)) {
                Text(
                    homeLtr(lane.kind.title), color = UacColors.TextPrimary, fontSize = 12.5.sp, lineHeight = 17.sp,
                    fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
                Text(
                    if (second == lane.peer || second == "–") homeLatinDigits(homeLtr(second)) else AnnotatedString(second),
                    color = UacColors.TextSecondary, fontSize = 10.5.sp, fontFamily = font,
                    lineHeight = 15.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
                )
            }
            Column(horizontalAlignment = Alignment.End) {
                Text(
                    torLaneLabel(lane.state), color = stateColor, fontSize = 11.sp, lineHeight = 17.sp,
                    fontFamily = font, fontWeight = FontWeight.Medium, maxLines = 1,
                )
                val count = when {
                    proven && lane.millis > 0 -> "${lane.millis} ms"
                    lane.total > 0 -> "${lane.tried} / ${lane.total}"
                    else -> ""
                }
                Text(homeLtr(count), color = UacColors.TextSecondary, fontSize = 10.5.sp, lineHeight = 15.sp, maxLines = 1)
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
private fun torLaneLabel(state: TorLaneState): String = when (state) {
    TorLaneState.WAITING -> homeText("Waiting", "در انتظار")
    TorLaneState.TRYING -> homeText("Trying bridges", "در حال امتحان پل‌ها")
    TorLaneState.ANSWERED -> homeText("Bridge answered", "پل جواب داد")
    TorLaneState.SELECTED -> homeText("Selected", "انتخاب شد")
    TorLaneState.FAILED -> homeText("No bridge answered", "پلی جواب نداد")
    TorLaneState.EMPTY -> homeText("No bridges", "پلی ندارد")
    TorLaneState.STOPPED -> homeText("Stopped", "متوقف شد")
}

@Composable
private fun torLaneNote(note: String): String = when {
    note == "scanning bridges" -> homeText("Checking which bridges answer", "بررسی اینکه کدام پل‌ها جواب می‌دهند")
    note == "offer created" -> homeText("Asking the broker for a volunteer", "درخواست داوطلب از واسطه")
    note == "broker rendezvous peer received" -> homeText("Volunteer found, connecting", "داوطلب پیدا شد، در حال اتصال")
    note.startsWith("broker failure") -> homeText("Broker did not answer", "واسطه جواب نداد")
    note.startsWith("trying a new proxy") -> homeText("Trying another volunteer", "امتحان یک داوطلب دیگر")
    note.startsWith("offer creation failure") -> homeText("Could not prepare the WebRTC offer", "آماده‌سازی WebRTC ناموفق بود")
    else -> note
}

@Composable
private fun torBootstrapPlain(percent: Int): String = when {
    percent < 10 -> homeText("Starting the transports", "راه‌اندازی مسیرها")
    percent < 15 -> homeText("Waiting for a bridge handshake", "در انتظار دست‌دهی با پل")
    percent < 50 -> homeText("Bridge reached, loading network status", "به پل رسید، دریافت وضعیت شبکه")
    percent < 80 -> homeText("Loading the relay list", "دریافت فهرست رله‌ها")
    else -> homeText("Building a Tor circuit", "ساخت مدار تور")
}

@Composable
private fun torLaneStep(): String {
    val snap by TorLiveFlow.snapshot.collectAsStateWithLifecycle()
    val wave = snap.stage(com.uacspoofer.mobile.engine.tor.TorFlowStageId.BATCH).detail
    return when {
        snap.percent in 1..99 -> homeText("Tor", "تور") + " " + homeLtr("${snap.percent}%") + " · " +
            torBootstrapPlain(snap.percent)
        wave.isNotBlank() -> homeText("Wave $wave", "موج $wave")
        else -> ""
    }
}

@Composable
internal fun TorConnectSheet(modifier: Modifier = Modifier) {
    val context = LocalContext.current
    val panelStore = remember(context) { ConnectPanelStore.get(context) }
    val panelMode by panelStore.steps.collectAsStateWithLifecycle()
    val engineMode = rememberDisplayedEngineMode()
    val connection by ConnectionStateStore.state.collectAsStateWithLifecycle()
    val lanes by TorLanes.lanes.collectAsStateWithLifecycle()
    val previous = remember { mutableStateOf(connection) }
    LaunchedEffect(connection, engineMode.isTor) {
        val enteredError = connection == ConnectionState.ERROR && previous.value != ConnectionState.ERROR
        previous.value = connection
        if (engineMode.isTor && enteredError) panelStore.setSteps(ConnectPanelMode.OPEN)
    }
    if (!engineMode.isTor) return
    val visible = connection == ConnectionState.CONNECTING || connection == ConnectionState.ERROR
    if (!visible || lanes.isEmpty() || panelMode == ConnectPanelMode.CLOSED) return
    val persian = LocalHomePersian.current
    val font = homeLocalizedFont()
    val paint = connectPanelPaint(primary = true)
    val shape = RoundedCornerShape(18.dp)
    val step = torLaneStep()
    val settled = lanes.count { !it.state.searching }
    val title = homeText("Parallel routes", "مسیرهای موازی")
    var dragDown by remember { mutableFloatStateOf(0f) }
    CompositionLocalProvider(
        LocalLayoutDirection provides if (persian) LayoutDirection.Rtl else LayoutDirection.Ltr,
    ) {
        Box(
            modifier
                .fillMaxWidth()
                .animateContentSize(tween(250, easing = FastOutSlowInEasing)),
            contentAlignment = Alignment.BottomCenter,
        ) {
            AnimatedContent(
                targetState = panelMode == ConnectPanelMode.OPEN,
                transitionSpec = { ContentTransform(fadeIn(tween(250)), fadeOut(tween(250)), sizeTransform = null) },
                label = "tor-lanes-fold",
            ) { expanded ->
                if (!expanded) {
                    CollapsedConnectSteps(
                        title = if (step.isBlank()) title else "$title · ${homeLatinDigits(step)}",
                        state = when {
                            connection == ConnectionState.ERROR -> MiniStepState.FAILED
                            lanes.any { it.state == TorLaneState.SELECTED } -> MiniStepState.DONE
                            else -> MiniStepState.RUNNING
                        },
                        done = settled,
                        total = lanes.size,
                        paint = paint,
                        onExpand = { panelStore.setSteps(ConnectPanelMode.OPEN) },
                    )
                } else Column(
                    Modifier
                        .fillMaxWidth()
                        .clip(shape)
                        .background(paint.background)
                        .border(1.dp, paint.border.copy(alpha = 0.75f), shape)
                        .padding(horizontal = 12.dp, vertical = 11.dp),
                    verticalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 4.dp)
                            .pointerInput(Unit) {
                                detectVerticalDragGestures(
                                    onDragStart = { dragDown = 0f },
                                    onVerticalDrag = { _, dy -> if (dy > 0f) dragDown += dy },
                                    onDragEnd = {
                                        if (dragDown > 48.dp.toPx()) panelStore.setSteps(ConnectPanelMode.COLLAPSED)
                                        dragDown = 0f
                                    },
                                    onDragCancel = { dragDown = 0f },
                                )
                            },
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            title, color = UacColors.TextPrimary, fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold, fontFamily = font,
                        )
                        Spacer(Modifier.weight(1f))
                        ConnectPanelActions(
                            onCollapse = { panelStore.setSteps(ConnectPanelMode.COLLAPSED) },
                            onClose = { panelStore.setSteps(ConnectPanelMode.CLOSED) },
                        )
                    }
                    TorLaneBoard(lanes, if (connection == ConnectionState.CONNECTING) step else "", font)
                }
            }
        }
    }
}
