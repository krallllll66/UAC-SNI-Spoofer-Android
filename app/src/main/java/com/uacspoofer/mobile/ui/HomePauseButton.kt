package com.uacspoofer.mobile.ui

import android.content.Context
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.Crossfade
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.foundation.LocalIndication
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.focusable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.indication
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.absoluteOffset
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.rounded.Pause
import androidx.compose.material.icons.rounded.PlayArrow
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Shadow
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.input.pointer.AwaitPointerEventScope
import androidx.compose.ui.input.pointer.PointerEventPass
import androidx.compose.ui.input.pointer.PointerInputChange
import androidx.compose.ui.input.pointer.isOutOfBounds
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.input.pointer.positionChange
import androidx.compose.ui.input.pointer.positionChangeIgnoreConsumed
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.round
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import kotlin.math.hypot
import kotlin.math.sqrt
import kotlinx.coroutines.delay

internal fun homePauseShown(state: ConnectionState): Boolean = state == ConnectionState.CONNECTED

internal const val HOME_PAUSED_VALUE = "—"

internal const val HomePauseHoldMs = 2_000L

private const val HomePauseLooseMs = 5_000L

private val HomePauseSlop = 6.dp

internal class HomePauseSpotStore(context: Context) {
    private val prefs = context.applicationContext.getSharedPreferences("home_pause_v1", Context.MODE_PRIVATE)

    fun read(): Offset? {
        val x = prefs.getFloat(KEY_X, Float.NaN)
        val y = prefs.getFloat(KEY_Y, Float.NaN)
        return if (x in 0f..1f && y in 0f..1f) Offset(x, y) else null
    }

    fun write(spot: Offset?) {
        val edit = prefs.edit()
        if (spot == null) edit.remove(KEY_X).remove(KEY_Y) else edit.putFloat(KEY_X, spot.x).putFloat(KEY_Y, spot.y)
        edit.apply()
    }

    private companion object {
        const val KEY_X = "x"
        const val KEY_Y = "y"
    }
}

@Composable
internal fun HomePauseLayer(visible: Boolean, paused: Boolean, usual: Offset?, room: Rect, onClick: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val haptics = LocalHapticFeedback.current
    val store = remember(context) { HomePauseSpotStore(context) }
    var spot by remember(store) { mutableStateOf(store.read()) }
    var loose by remember { mutableStateOf(false) }
    var touched by remember { mutableStateOf(false) }
    // The corner while it goes with the finger.
    var carried by remember { mutableStateOf<Offset?>(null) }
    LaunchedEffect(visible) { if (!visible) loose = false }
    LaunchedEffect(loose, touched) {
        if (loose && !touched) {
            delay(HomePauseLooseMs)
            loose = false
        }
    }
    val resting = spot?.let { Offset(room.left + room.width * it.x, room.top + room.height * it.y) } ?: usual ?: return
    val restingNow by rememberUpdatedState(resting)
    val roomNow by rememberUpdatedState(room)
    AnimatedVisibility(
        visible = visible,
        modifier = Modifier
            .absoluteOffset { (carried ?: restingNow).round() }
            .pointerInput(store) {
                awaitEachGesture {
                    val down = awaitFirstDown(requireUnconsumed = false, pass = PointerEventPass.Initial)
                    val again = loose
                    if (again) {
                        down.consume()
                    } else {
                        if (!staysHeld(down)) return@awaitEachGesture
                        loose = true
                        haptics.performHapticFeedback(HapticFeedbackType.LongPress)
                    }
                    touched = true
                    try {
                        val from = restingNow
                        var way = Offset.Zero
                        do {
                            val change = awaitPointerEvent(PointerEventPass.Initial).changes.firstOrNull { it.id == down.id }
                            if (change != null) {
                                way += change.positionChange()
                                change.consume()
                                if (carried != null || way.getDistance() > HomePauseSlop.toPx()) {
                                    val space = roomNow
                                    carried = Offset(
                                        (from.x + way.x).coerceIn(space.left, space.right),
                                        (from.y + way.y).coerceIn(space.top, space.bottom),
                                    )
                                }
                            }
                        } while (change != null && change.pressed)
                        val end = carried
                        if (end != null) {
                            val space = roomNow
                            val put = Offset(
                                if (space.width > 0f) (end.x - space.left) / space.width else 0f,
                                if (space.height > 0f) (end.y - space.top) / space.height else 0f,
                            )
                            spot = put
                            store.write(put)
                        }
                        // A short touch of the loose button only fixes it again.
                        if (end != null || again) loose = false
                    } finally {
                        carried = null
                        touched = false
                    }
                }
            },
        enter = fadeIn(UacMotion.standard()) + scaleIn(UacMotion.standard(), initialScale = 0.8f),
        exit = fadeOut(UacMotion.quick()),
    ) {
        HomePauseButton(paused = paused, onClick = onClick, loose = loose || touched, moved = spot != null)
    }
}

private suspend fun AwaitPointerEventScope.staysHeld(down: PointerInputChange): Boolean =
    withTimeoutOrNull(HomePauseHoldMs) {
        do {
            val change = awaitPointerEvent(PointerEventPass.Final).changes.firstOrNull { it.id == down.id }
        } while (
            change != null && change.pressed && !change.isOutOfBounds(size, extendedTouchPadding) &&
            !(change.isConsumed && change.positionChangeIgnoreConsumed() != Offset.Zero)
        )
    } == null

@Composable
internal fun HomePauseButton(paused: Boolean, onClick: () -> Unit, loose: Boolean, moved: Boolean) {
    val tint by animateColorAsState(
        if (paused) UacColors.DisconnectingAmber else styleTokens()?.gradientEnd ?: UacColors.ConnectedGreen,
        UacMotion.standard(),
        label = "home-pause-tint",
    )
    val fill by animateFloatAsState(if (paused) 0.92f else 0.10f, UacMotion.standard(), label = "home-pause-fill")
    val lift by animateFloatAsState(if (loose) 1f else 0f, UacMotion.standard(), label = "home-pause-lift")
    val solid by animateFloatAsState(if (loose || moved) 1f else 0f, UacMotion.standard(), label = "home-pause-solid")
    val touch = remember { MutableInteractionSource() }
    val under = UacColors.BackgroundTop
    Column(
        modifier = Modifier
            .graphicsLayer {
                scaleX = 1f + 0.15f * lift
                scaleY = scaleX
            }
            .width(HomePauseWidth)
            .clickable(touch, indication = null, role = Role.Button, onClick = onClick)
            .padding(vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Box(
            Modifier
                .size(40.dp)
                .clip(CircleShape)
                .background(under.copy(alpha = solid))
                .background(tint.copy(alpha = fill))
                .indication(touch, LocalIndication.current)
                .border((1f + lift).dp, tint.copy(alpha = 0.55f + 0.45f * lift), CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            Crossfade(paused, animationSpec = UacMotion.quick(), label = "home-pause-icon") { now ->
                Icon(
                    if (now) Icons.Rounded.PlayArrow else Icons.Rounded.Pause,
                    contentDescription = null,
                    tint = if (now) UacColors.BackgroundTop else tint,
                    modifier = Modifier.size(22.dp),
                )
            }
        }
        Crossfade(if (loose) null else paused, animationSpec = UacMotion.quick(), label = "home-pause-word") { now ->
            Text(
                text = when (now) {
                    null -> homeText("Move me", "جابه‌جا کن")
                    true -> homeText("Resume", "ادامه")
                    false -> homeText("Pause", "توقف موقت")
                },
                color = if (now == false) UacColors.TextPrimary else tint,
                fontSize = 12.sp,
                lineHeight = 20.sp,
                fontWeight = FontWeight.Medium,
                fontFamily = homeLocalizedFont(),
                textAlign = TextAlign.Center,
                maxLines = 1,
                style = LocalTextStyle.current.copy(shadow = Shadow(under.copy(alpha = solid), blurRadius = 8f * solid)),
            )
        }
    }
}

@Composable
internal fun HomePausedCard(compact: Boolean, onLogClick: () -> Unit, modifier: Modifier = Modifier) {
    val tuned = styleTokens()
    val shape = RoundedCornerShape(if (compact) 15.dp else 17.dp)
    val entries by AppLogRepository.entries.collectAsStateWithLifecycle()
    val quiet = UacColors.TextSecondary
    val iconSize = HomeFit.insightIcon(tuned)
    Row(
        modifier = modifier
            .height(HomeFit.insightCard(tuned))
            .background(tuned?.insightFill ?: UacColors.Surface.copy(alpha = 0.82f), shape)
            .border(0.75.dp, UacColors.CardBorder, shape)
            .padding(horizontal = 5.dp, vertical = HomeFit.InsightPad),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val third = Modifier.weight(1f).fillMaxHeight()
        val inner = Modifier.padding(horizontal = 3.dp, vertical = HomeFit.InsightItemPad)
        HomeCardItem(
            value = AnnotatedString(HOME_PAUSED_VALUE),
            label = homeText("Ping", "پینگ"),
            detail = "",
            detailColor = quiet,
            modifier = third.trackHomeSlot(HomeRemoteSlot.Ping).focusable().then(inner),
            valueColor = quiet,
        ) { PingBars(null, quiet, iconSize) }
        PausedCardDivider()
        HomeCardItem(
            value = AnnotatedString(HOME_PAUSED_VALUE),
            label = homeText("Country", "کشور"),
            detail = "",
            detailColor = quiet,
            modifier = third.trackHomeSlot(HomeRemoteSlot.Country).focusable().then(inner),
            valueColor = quiet,
        ) { Icon(Icons.Outlined.Public, contentDescription = null, tint = quiet, modifier = Modifier.size(iconSize)) }
        PausedCardDivider()
        // The log goes on during a pause.
        HomeCardItem(
            value = AnnotatedString(entries.size.toString()),
            label = homeText("Logs", "لاگ"),
            detail = "",
            detailColor = quiet,
            modifier = third
                .trackHomeSlot(HomeRemoteSlot.Log)
                .clip(RoundedCornerShape(12.dp))
                .clickable(role = Role.Button, onClick = onLogClick)
                .then(inner),
        ) { Icon(Icons.Outlined.Description, contentDescription = null, tint = quiet, modifier = Modifier.size(iconSize)) }
    }
}

@Composable
internal fun HomePausedLogsDialog(visible: Boolean, onDismissRequest: () -> Unit) {
    val entries by AppLogRepository.entries.collectAsStateWithLifecycle()
    HomeLogsDialog(visible = visible, entries = entries, onDismissRequest = onDismissRequest)
}

@Composable
private fun PausedCardDivider() {
    Box(Modifier.fillMaxHeight(0.52f).width(1.dp).background(Color.White.copy(alpha = 0.10f)))
}

internal val HomePauseWidth = 72.dp
internal val HomePauseHeight = 68.dp

internal fun homePausePlace(width: Dp, height: Dp, diameter: Dp): Pair<Dp, Dp> {
    val usualX = diameter / 2 + 44.dp
    val usualY = diameter * 0.32f
    val x = minOf(usualX, ((width - HomePauseWidth) / 2 - HomePauseEdge).coerceAtLeast(0.dp))
    val far = hypot(usualX.value, usualY.value - PauseCircleLift)
    val wantedY = if (x < usualX) (PauseCircleLift + sqrt(far * far - x.value * x.value)).dp else usualY
    val y = minOf(wantedY, (height - HomePauseHeight) / 2).coerceAtLeast(0.dp)
    return x to y
}

internal fun homePauseCorner(button: Rect, engines: Rect?, middle: Float, gap: Float): Offset =
    if (engines != null && engines.inflate(gap).overlaps(button)) Offset(2 * middle - button.right, button.top) else button.topLeft

internal val HomePauseEdge = 8.dp

private const val PauseCircleLift = 10f
