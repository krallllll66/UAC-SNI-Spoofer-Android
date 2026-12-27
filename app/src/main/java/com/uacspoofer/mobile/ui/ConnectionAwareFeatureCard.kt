// SCD-COR Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - SCD-COR Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover SCD-COR Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

package com.uacspoofer.mobile.ui
import android.content.Intent
import com.uacspoofer.mobile.vpn.UacVpnService
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.SizeTransform
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInVertically
import androidx.compose.animation.slideOutVertically
import androidx.compose.animation.togetherWith
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.SpanStyle
import androidx.compose.ui.text.buildAnnotatedString
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.withStyle
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.engine.pow.PowEngineStore
import com.uacspoofer.mobile.engine.direct.DirectStatusStore
import com.uacspoofer.mobile.engine.pow.PowLiveExit
import com.uacspoofer.mobile.engine.tor.TorEngineStore
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogLevel
import com.uacspoofer.mobile.profiles.CountryMetadata
import com.uacspoofer.mobile.profiles.ProxyProfile
import com.uacspoofer.mobile.ui.theme.AppTheme
import com.uacspoofer.mobile.ui.theme.UacThemeState
import com.uacspoofer.mobile.ui.theme.styleTokens
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.neonDp
import com.uacspoofer.mobile.vpn.ConnectionMetricsStore
import com.uacspoofer.mobile.vpn.ExitIpInfoRepository
import com.uacspoofer.mobile.vpn.ExitIpInfoState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

@Composable
internal fun ConnectionAwareFeatureCard(
    state: ConnectionState,
    profile: ProxyProfile,
    accent: Color,
    compact: Boolean,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current.applicationContext
    val engineMode = rememberDisplayedEngineMode()
    val torStore = remember(context) { TorEngineStore.get(context) }
    val torSettings by torStore.settings.collectAsStateWithLifecycle()
    val powStore = remember(context) { PowEngineStore.get(context) }
    val powSettings by powStore.settings.collectAsStateWithLifecycle()
    val metrics by ConnectionMetricsStore.metrics.collectAsStateWithLifecycle()
    val entries by AppLogRepository.entries.collectAsStateWithLifecycle()
    val exitInfoRepository = remember(context) { ExitIpInfoRepository.get(context) }
    val rawExitInfoState by exitInfoRepository.state.collectAsStateWithLifecycle()
    val powWarpOnly by PowLiveExit.warpOnlyState.collectAsStateWithLifecycle()
    val directStatus by DirectStatusStore.status.collectAsStateWithLifecycle()
    val lookupId = ExitIpInfoRepository.lookupId(
        profile.id,
        torEngine = engineMode.isTor,
        exitCountryCode = when {
            engineMode.isTor -> torSettings.exitCountryCode
            engineMode.isPow && powWarpOnly -> ""
            engineMode.isPow -> powSettings.exitCountryCode
            else -> ""
        },
        powEngine = engineMode.isPow,
        powWarpOnly = engineMode.isPow && powWarpOnly,
        directModeKey = directStatus.exitLookupKey.takeIf { engineMode.isDirect },
        foxyEngine = engineMode.isFoxy,
    )
    val exitInfoState = if (rawExitInfoState.profileId == lookupId) {
        rawExitInfoState
    } else {
        ExitIpInfoState(profileId = lookupId, isLoading = state == ConnectionState.CONNECTED)
    }
    val resolvedExitCountry = remember(exitInfoState.info) {
        exitInfoState.info
            ?.let { CountryMetadata.resolve(it.countryCode, it.country) }
            ?.takeIf { it.isKnown }
    }
    val directExit = directStatus.exitCountryCode.takeIf { engineMode.isDirect && it.isNotEmpty() }
    val foxyCode by com.uacspoofer.mobile.engine.foxy.FoxyStatusStore.countryCode.collectAsStateWithLifecycle()
    val foxyExit = foxyCode.takeIf { engineMode.isFoxy && it.isNotEmpty() }
    val displayedCountry = (foxyExit ?: directExit)?.let { CountryMetadata.resolve(it, null) } ?: resolvedExitCountry
        ?: if (engineMode.isXray && !engineMode.isFoxy) profile.country else CountryMetadata.UNKNOWN
    val errorCount = remember(entries) { entries.count { it.level == LogLevel.ERROR } }
    val scope = rememberCoroutineScope()
    var activeDialog by remember { mutableStateOf<HomeMetricDialog?>(null) }

    LaunchedEffect(state, lookupId) {
        if (state == ConnectionState.CONNECTED) {
            if (engineMode.isTor || engineMode.isPow || engineMode.isFoxy || engineMode.isUrnetwork) delay(6_000)
            exitInfoRepository.refresh(profile.id, force = engineMode.isTor || engineMode.isPow || engineMode.isFoxy || engineMode.isUrnetwork)
        } else {
            activeDialog = null
        }
    }

    AnimatedContent(
        targetState = state == ConnectionState.CONNECTED,
        modifier = modifier,
        transitionSpec = {
            (fadeIn(tween(260, easing = FastOutSlowInEasing)) +
                slideInVertically(tween(300, easing = FastOutSlowInEasing)) { it / 7 })
                .togetherWith(
                    fadeOut(tween(180)) +
                        slideOutVertically(tween(220, easing = FastOutSlowInEasing)) { -it / 9 },
                )
                .using(SizeTransform(clip = false, sizeAnimationSpec = { _, _ -> tween(300) }))
        },
        label = "home-connection-insights",
    ) { connected ->
        if (connected) {
            ConnectedInsightsCard(
                latencyMs = metrics.latencyMs,
                measuringLatency = metrics.isMeasuringLatency,
                country = displayedCountry,
                logCount = entries.size,
                errorCount = errorCount,
                compact = compact,
                onPingClick = { activeDialog = HomeMetricDialog.PING },
                onCountryClick = {
                    activeDialog = HomeMetricDialog.COUNTRY
                    scope.launch { exitInfoRepository.refresh(profile.id) }
                },
                onLogClick = { activeDialog = HomeMetricDialog.LOGS },
            )
        } else {
            FeatureCard(accent = accent, compact = compact, modifier = Modifier.fillMaxWidth())
        }
    }

    HomePingDialog(
        visible = activeDialog == HomeMetricDialog.PING,
        metrics = metrics,
        throughTor = engineMode.isTor,
        throughPow = engineMode.isPow,
        throughDirect = engineMode.isDirect,
        onRefresh = {
            context.startService(
                Intent(context, UacVpnService::class.java)
                    .setAction(UacVpnService.ACTION_REFRESH_LATENCY),
            )
        },
        onDismissRequest = { activeDialog = null },
    )
    HomeCountryDialog(
        visible = activeDialog == HomeMetricDialog.COUNTRY,
        state = exitInfoState,
        throughTor = engineMode.isTor,
        throughPow = engineMode.isPow,
        throughDirect = engineMode.isDirect,
        onRefresh = { scope.launch { exitInfoRepository.refresh(profile.id, force = true) } },
        onDismissRequest = { activeDialog = null },
    )
    HomeLogsDialog(
        visible = activeDialog == HomeMetricDialog.LOGS,
        entries = entries,
        onDismissRequest = { activeDialog = null },
    )
}

@Composable
private fun ConnectedInsightsCard(
    latencyMs: Long?,
    measuringLatency: Boolean,
    country: CountryMetadata,
    logCount: Int,
    errorCount: Int,
    compact: Boolean,
    onPingClick: () -> Unit,
    onCountryClick: () -> Unit,
    onLogClick: () -> Unit,
) {
    val isPersian = LocalHomePersian.current
    val tuned = styleTokens()
    val solaris = UacThemeState.theme == AppTheme.SOLARIS
    val shape = RoundedCornerShape(
        if (tuned != null) neonDp(compact, 17f, 15f, tuned.insightCorner) else if (compact) 15.dp else 17.dp,
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(HomeFit.insightCard(tuned))
            .then(if (tuned != null) Modifier.graphicsLayer { alpha = tuned.insightAlpha } else Modifier)
            .background(tuned?.insightFill ?: UacColors.Surface.copy(alpha = 0.82f), shape)
            .border(
                tuned?.insightBorder?.dp ?: 0.75.dp,
                if (tuned != null) {
                    val legacy = if (solaris) UacColors.CardBorder else tuned.insightBorderColor
                    val untouched = tuned.cardBorderStart == tuned.cardBorderColor &&
                        tuned.cardBorderEnd == tuned.cardBorderColor
                    Brush.linearGradient(
                        if (untouched) listOf(legacy, legacy) else listOf(tuned.cardBorderStart, tuned.cardBorderEnd),
                    )
                } else {
                    Brush.linearGradient(listOf(UacColors.CardBorder, UacColors.CardBorder))
                },
                shape,
            )
            .padding(horizontal = 5.dp, vertical = HomeFit.InsightPad),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val pingQuality = latencyColor(latencyMs)
        val measured = !measuringLatency && latencyMs != null
        val iconSize = HomeFit.insightIcon(tuned)
        val iconColor = tuned?.insightIconColor ?: UacColors.DisconnectedBlue
        InsightItem(
            value = buildAnnotatedString {
                if (measuringLatency || latencyMs == null) {
                    append('…')
                } else {
                    append(latencyMs.toString())
                    withStyle(SpanStyle(color = UacColors.TextSecondary, fontSize = 0.72f.em, fontWeight = FontWeight.Medium)) {
                        append(" ms")
                    }
                }
            },
            label = homeText("Ping", "پینگ"),
            valueSize = HomeFit.insightHeroSize(tuned),
            valueColor = if (measured) pingQuality else Color.White,
            onClick = onPingClick,
            remoteSlot = HomeRemoteSlot.Ping,
            modifier = Modifier.weight(1f),
        ) {
            if (measuringLatency) {
                CircularProgressIndicator(Modifier.size(iconSize - 2.dp), color = UacColors.DisconnectedBlue, strokeWidth = 2.dp)
            } else {
                PingBars(latencyMs, pingQuality, iconSize)
            }
        }
        InsightDivider()
        val flag = CountryFlagResources.drawableFor(country.countryCode)
        InsightItem(
            value = AnnotatedString(homeCountryName(country, isPersian) ?: homeText("Unknown", "نامشخص")),
            label = homeText("Country", "کشور"),
            // Only information, so a little quieter than the other two.
            valueSize = HomeFit.insightValueSize(tuned) - 1f,
            valueColor = Color.White.copy(alpha = 0.84f),
            onClick = onCountryClick,
            remoteSlot = HomeRemoteSlot.Country,
            modifier = Modifier.weight(1f),
        ) {
            if (flag != null) {
                HomeCardFlag(flag, iconSize)
            } else {
                Icon(Icons.Outlined.Public, null, tint = if (solaris) UacColors.ConnectedGreen else iconColor, modifier = Modifier.size(iconSize))
            }
        }
        InsightDivider()
        InsightItem(
            value = AnnotatedString(logCount.toString()),
            label = homeText("Logs", "لاگ"),
            onClick = onLogClick,
            remoteSlot = HomeRemoteSlot.Log,
            modifier = Modifier.weight(1f),
        ) {
            val red = if (UacThemeState.isNeon) UacColors.ErrorRed else Color(0xFFFF7483)
            HomeCardBadged(errorCount, red) {
                Icon(
                    Icons.Outlined.Description,
                    null,
                    tint = if (errorCount == 0) latencyColor(0L) else red,
                    modifier = Modifier.size(iconSize),
                )
            }
        }
    }
}

@Composable
private fun InsightItem(
    value: AnnotatedString,
    onClick: () -> Unit,
    remoteSlot: HomeRemoteSlot,
    modifier: Modifier,
    label: String = "",
    detail: String = "",
    detailColor: Color = UacColors.TextSecondary,
    valueSize: Float? = null,
    valueColor: Color = Color.White,
    icon: @Composable () -> Unit,
) {
    HomeCardItem(
        value = value,
        label = label,
        detail = detail,
        detailColor = detailColor,
        valueSize = valueSize,
        valueColor = valueColor,
        icon = icon,
        modifier = modifier
            .fillMaxHeight()
            .trackHomeSlot(remoteSlot)
            .clip(RoundedCornerShape(12.dp))
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 3.dp, vertical = HomeFit.InsightItemPad),
    )
}
private enum class HomeMetricDialog {
    PING,
    COUNTRY,
    LOGS,
}

@Composable
private fun InsightDivider() {
    Box(Modifier.fillMaxHeight(0.52f).width(1.dp).background(Color.White.copy(alpha = 0.10f)))
}

private fun latencyColor(latencyMs: Long?): Color = when {
    latencyMs == null -> UacColors.TextSecondary
    latencyMs <= 250L -> if (com.uacspoofer.mobile.ui.theme.UacThemeState.isNeon) styleTokens()!!.insightGood else UacColors.ConnectedGreen
    latencyMs <= 500L -> if (com.uacspoofer.mobile.ui.theme.UacThemeState.isNeon) styleTokens()!!.insightMid else Color(0xFFFFC857)
    else -> if (com.uacspoofer.mobile.ui.theme.UacThemeState.isNeon) styleTokens()!!.insightBad else Color(0xFFFF7483)
}
