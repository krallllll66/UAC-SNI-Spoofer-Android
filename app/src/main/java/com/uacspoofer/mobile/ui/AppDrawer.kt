// SCD-COR Direct integration additions.
// Copyright (c) 2026 Floxu1 (behroozuac) - SCD-COR Direct contributions only.
// SPDX-License-Identifier: AGPL-3.0-only
// The license identifier and additional terms cover SCD-COR Direct contributions only.
// Additional terms: core/direct/NOTICE.md (repository root; AGPL-3.0 sections 7(b), 7(c)).
// Pre-existing and third-party authorship, rights, and licenses are preserved.

package com.uacspoofer.mobile.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.layout.heightIn
import androidx.compose.material.icons.outlined.StarOutline
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowLeft
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ListAlt
import androidx.compose.material.icons.outlined.BatteryChargingFull
import androidx.compose.material.icons.outlined.Block
import androidx.compose.material.icons.outlined.Code
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Home
import androidx.compose.material.icons.outlined.Language
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Speed
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.EngineMode
import com.uacspoofer.mobile.engine.EngineModeStore
import com.uacspoofer.mobile.platform.PlatformFeatures
import androidx.compose.material.icons.outlined.Star
import androidx.compose.material.icons.outlined.Settings
import androidx.compose.material.icons.outlined.SupportAgent
import androidx.compose.material.icons.outlined.Tune
import androidx.compose.ui.res.painterResource
import com.uacspoofer.mobile.R
import androidx.compose.material3.DrawerState
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.isSpecified
import androidx.compose.ui.graphics.lerp
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.UacThemeState
import com.uacspoofer.mobile.update.AppUpdateManager
import kotlinx.coroutines.delay

internal enum class DrawerDestination {
    HOME,
    ENGINE_PICKER,
    CONFIGS,
    SNI_SCANNER,
    SNI_MAKER,
    ROUTE_SPEED_TEST,
    LIVE_LOGS,
    APP_BYPASS,
    BATTERY,
    SETTINGS,
    ADVANCED_SETTINGS,
    POW_SETTINGS,
    TOR_SETTINGS,
    DIRECT_SETTINGS,
    FOXY_SETTINGS,
    URNETWORK_SETTINGS,
    SUPPORT,
}

internal enum class DrawerLanguage {
    PERSIAN,
    ENGLISH,
}

private data class DrawerItem(
    val destination: DrawerDestination,
    val label: String,
    val icon: ImageVector,
)

private val DrawerBlue get() = if (UacThemeState.isNeon) UacColors.DisconnectedBlue else Color(0xFF299EFF)
private val DrawerText get() = if (UacThemeState.isNeon) UacColors.TextPrimary else Color(0xFFE7EEF8)
private val DrawerMuted get() = if (UacThemeState.isNeon) UacColors.TextSecondary else Color(0xFF98A9BF)
private val DrawerDivider get() = if (UacThemeState.isNeon) UacColors.Divider else Color(0x263E5874)

internal fun DrawerDestination.visibleFor(mode: EngineMode): Boolean = when (this) {
    DrawerDestination.SNI_MAKER,
    DrawerDestination.ROUTE_SPEED_TEST -> mode.isXray
    DrawerDestination.SNI_SCANNER -> !mode.isXray && !mode.isFoxy
    DrawerDestination.CONFIGS -> !mode.isFoxy
    // Every method's settings page is always reachable, connected or not, whatever method is selected.
    DrawerDestination.ADVANCED_SETTINGS,
    DrawerDestination.POW_SETTINGS,
    DrawerDestination.TOR_SETTINGS,
    DrawerDestination.DIRECT_SETTINGS,
    DrawerDestination.FOXY_SETTINGS,
    DrawerDestination.URNETWORK_SETTINGS -> true
    DrawerDestination.APP_BYPASS -> PlatformFeatures.PER_APP_ROUTING
    DrawerDestination.BATTERY -> PlatformFeatures.BATTERY_MANAGEMENT
    else -> true
}

private fun drawerItemsFor(mode: EngineMode): List<DrawerItem> = buildList {
    add(DrawerItem(DrawerDestination.HOME, "Home", Icons.Outlined.Home))
    add(DrawerItem(DrawerDestination.ENGINE_PICKER, "Connection method", Icons.Outlined.Public))
    if (mode.isFoxy) {
        // Foxy: country and account live in its own settings page.
    } else if (!mode.isXray) {
        add(DrawerItem(DrawerDestination.CONFIGS, "Select country", Icons.Outlined.Public))
        add(DrawerItem(DrawerDestination.SNI_SCANNER, "SNI Scanner", Icons.Outlined.Search))
    } else {
        add(DrawerItem(DrawerDestination.CONFIGS, "Configs", Icons.Outlined.Description))
        add(DrawerItem(DrawerDestination.SNI_MAKER, "Config Maker", Icons.Outlined.Code))
        add(DrawerItem(DrawerDestination.ROUTE_SPEED_TEST, "Route Speed Test", Icons.Outlined.Speed))
    }
    add(DrawerItem(DrawerDestination.LIVE_LOGS, "Logs", Icons.AutoMirrored.Outlined.ListAlt))
    if (PlatformFeatures.PER_APP_ROUTING) add(DrawerItem(DrawerDestination.APP_BYPASS, "App Bypass", Icons.Outlined.Block))
    if (PlatformFeatures.BATTERY_MANAGEMENT) add(DrawerItem(DrawerDestination.BATTERY, "Battery Management", Icons.Outlined.BatteryChargingFull))
    add(DrawerItem(DrawerDestination.SETTINGS, "General settings", Icons.Outlined.Settings))
    add(DrawerItem(DrawerDestination.ADVANCED_SETTINGS, "Xray settings", Icons.Outlined.Tune))
    add(DrawerItem(DrawerDestination.POW_SETTINGS, "PoW settings", Icons.Outlined.Tune))
    add(DrawerItem(DrawerDestination.TOR_SETTINGS, "Tor settings", Icons.Outlined.Tune))
    add(DrawerItem(DrawerDestination.DIRECT_SETTINGS, "Direct settings", Icons.Outlined.Tune))
    add(DrawerItem(DrawerDestination.FOXY_SETTINGS, "Foxy settings", Icons.Outlined.Tune))
    add(DrawerItem(DrawerDestination.URNETWORK_SETTINGS, "URnetwork settings", Icons.Outlined.Tune))
    // Support is always the last item, for every engine.
    add(DrawerItem(DrawerDestination.SUPPORT, "Support", Icons.Outlined.SupportAgent))
}

@Suppress("DEPRECATION")
internal suspend fun DrawerState.moveTo(open: Boolean) {
    if (open) {
        animateTo(DrawerValue.Open, UacMotion.page())
    } else {
        animateTo(DrawerValue.Closed, UacMotion.standard())
    }
}

private fun colorBetween(from: Color, to: Color, fraction: Float): Color = when {
    fraction <= 0f -> from
    fraction >= 1f -> to
    else -> lerp(from, to, fraction)
}

@Composable
internal fun DrawerOverlay(
    visible: Boolean,
    selectedDestination: DrawerDestination,
    selectedLanguage: DrawerLanguage,
    onDestinationSelected: (DrawerDestination) -> Unit,
    onLanguageSelected: (DrawerLanguage) -> Unit,
    onDismiss: () -> Unit,
) {
    Box(modifier = Modifier.fillMaxSize()) {
        AnimatedVisibility(
            visible = visible,
            enter = fadeIn(UacMotion.standard()),
            exit = fadeOut(UacMotion.standard()),
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .background(Color.Black.copy(alpha = 0.67f))
                    .clickable(
                        interactionSource = remember { MutableInteractionSource() },
                        indication = null,
                        role = Role.Button,
                        onClick = onDismiss,
                    ),
            )
        }

        AnimatedVisibility(
            visible = visible,
            modifier = Modifier.align(Alignment.TopStart),
            enter = slideInHorizontally(
                initialOffsetX = { -it },
                animationSpec = UacMotion.page(),
            ) + fadeIn(UacMotion.standard()),
            exit = slideOutHorizontally(
                targetOffsetX = { -it },
                animationSpec = UacMotion.standard(),
            ) + fadeOut(UacMotion.quick()),
        ) {
            AppDrawer(
                selectedDestination = selectedDestination,
                selectedLanguage = selectedLanguage,
                onDestinationSelected = onDestinationSelected,
                onLanguageSelected = onLanguageSelected,
                modifier = Modifier
                    .fillMaxHeight()
                    .fillMaxWidth(0.80f)
                    .widthIn(max = 340.dp)
                    .padding(start = 6.dp, top = 7.dp, bottom = 7.dp),
            )
        }
    }
}

@Composable
internal fun AppDrawer(
    selectedDestination: DrawerDestination,
    selectedLanguage: DrawerLanguage,
    onDestinationSelected: (DrawerDestination) -> Unit,
    onLanguageSelected: (DrawerLanguage) -> Unit,
    drawerOpen: Boolean = false,
    modifier: Modifier = Modifier,
) {
    val panelShape = RoundedCornerShape(28.dp)
    val isPersian = selectedLanguage == DrawerLanguage.PERSIAN
    val context = LocalContext.current.applicationContext
    val engineStore = remember(context) { EngineModeStore.get(context) }
    val engineMode by engineStore.mode.collectAsStateWithLifecycle()
    val items = remember(engineMode) { drawerItemsFor(engineMode) }
    val firstItemFocus = remember { FocusRequester() }
    val lastNavFocus = remember { FocusRequester() }
    val githubFocus = remember { FocusRequester() }
    val languageFocus = remember { FocusRequester() }
    val navBottomFocus = if (items.size <= 1) firstItemFocus else lastNavFocus
    val supportUpFocus = navBottomFocus

    LaunchedEffect(drawerOpen, items.firstOrNull()?.destination) {
        if (!drawerOpen) return@LaunchedEffect
        delay(80)
        runCatching { firstItemFocus.requestFocus() }
    }

    CompositionLocalProvider(LocalHomePersian provides isPersian) {
        BoxWithConstraints(
            modifier = modifier
            .graphicsLayer()
            .shadow(
                elevation = 10.dp,
                shape = panelShape,
                ambientColor = DrawerBlue.copy(alpha = 0.16f),
                spotColor = DrawerBlue.copy(alpha = 0.18f),
            )
            .clip(panelShape)
            .background(
                Brush.verticalGradient(
                    colors = if (UacColors.DrawerSurface.isSpecified) {
                        listOf(UacColors.DrawerSurface, UacColors.DrawerSurface)
                    } else if (UacThemeState.isNeon) {
                        listOf(
                            com.uacspoofer.mobile.ui.theme.UacColors.BackgroundTop,
                            com.uacspoofer.mobile.ui.theme.UacColors.BackgroundMiddle,
                            com.uacspoofer.mobile.ui.theme.UacColors.BackgroundBottom,
                        )
                    } else {
                        listOf(
                        Color(0xFF0A192C),
                        Color(0xFF071526),
                        Color(0xFF09182B),
                        )
                    },
                ),
            )
            .border(
                1.dp,
                if (com.uacspoofer.mobile.ui.theme.UacThemeState.isNeon) {
                    com.uacspoofer.mobile.ui.theme.UacColors.NeonMagenta.copy(alpha = 0.35f)
                } else {
                    Color(0x4A34516F)
                },
                panelShape,
            ),
        ) {
            val compact = maxHeight < 720.dp

            BoxWithConstraints(
                modifier = Modifier
                    .fillMaxSize()
                    .windowInsetsPadding(
                        WindowInsets.safeDrawing.only(WindowInsetsSides.Vertical),
                    ),
            ) {
            val viewportHeight = maxHeight
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .verticalScroll(rememberScrollState())
                    .heightIn(min = viewportHeight)
                    .padding(horizontal = 17.dp),
                verticalArrangement = Arrangement.SpaceBetween,
            ) {
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                DrawerHeader(compact = compact, engineMode = engineMode)
            HorizontalDivider(color = DrawerDivider, thickness = 1.dp)
            Spacer(Modifier.height(if (compact) 6.dp else 10.dp))

            items.forEachIndexed { index, item ->
                DrawerNavItem(
                    item = item,
                    selected = item.destination == selectedDestination,
                    compact = compact,
                    engineMode = engineMode,
                    onClick = { onDestinationSelected(item.destination) },
                    enabled = drawerOpen,
                    modifier = Modifier
                        .then(if (index == 0) Modifier.focusRequester(firstItemFocus) else Modifier)
                        .then(
                            if (index == items.lastIndex && index != 0) {
                                Modifier.focusRequester(lastNavFocus)
                            } else {
                                Modifier
                            },
                        )
                        .then(
                            if (index == items.lastIndex) {
                                Modifier.dpadMovesFocus(
                                    down = githubFocus,
                                )
                            } else {
                                Modifier
                            },
                        )
                        .keepFocusInDrawerHorizontally(consumeUp = index == 0),
                )
                if (index != items.lastIndex) {
                    Spacer(Modifier.height(if (compact) 1.dp else 3.dp))
                }
            }

            }
            Column {
            Spacer(Modifier.height(if (compact) 8.dp else 14.dp))
            DrawerSupportCard(
                compact = compact,
                enabled = drawerOpen,
                githubFocus = githubFocus,
                downFocus = languageFocus,
                upFocus = supportUpFocus,
            )
            Spacer(Modifier.height(if (compact) 8.dp else 12.dp))
            HorizontalDivider(color = DrawerDivider, thickness = 1.dp)
            Spacer(Modifier.height(if (compact) 6.dp else 10.dp))
            DrawerLanguageRow(
                selectedLanguage = selectedLanguage,
                onLanguageSelected = onLanguageSelected,
                compact = compact,
                enabled = drawerOpen,
                languageFocus = languageFocus,
                upFocus = githubFocus,
            )
            Spacer(Modifier.height(if (compact) 4.dp else 8.dp))
            }
            }
            }
        }
    }
}

@Composable
private fun DrawerHeader(compact: Boolean, engineMode: EngineMode) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(
                top = if (compact) 4.dp else 14.dp,
                bottom = if (compact) 6.dp else 12.dp,
            ),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        androidx.compose.foundation.Image(
            painter = painterResource(R.drawable.ic_uac_drawer_shield),
            contentDescription = null,
            modifier = Modifier.size(if (compact) 32.dp else 44.dp),
        )
        Spacer(Modifier.height(if (compact) 4.dp else 9.dp))
        Text(
            text = when {
                engineMode.isTor -> "SCD-COR TOR BRIDGE"
                engineMode.isPow -> "SCD-COR PoW"
                engineMode.isDirect -> "SCD-COR Direct"
                else -> "SCD-COR"
            },
            color = DrawerText,
            fontSize = if (compact) 16.sp else 19.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-0.3).sp,
            textAlign = TextAlign.Center,
        )
        Spacer(Modifier.height(if (compact) 1.dp else 3.dp))
        Text(
            text = homeText("Secure network tools", "ابزارهای امن شبکه"),
            color = DrawerMuted,
            fontSize = if (compact) 10.sp else 12.sp,
            fontWeight = FontWeight.Normal,
            fontFamily = homeLocalizedFont(),
            letterSpacing = 0.25.sp,
            textAlign = TextAlign.Center,
        )
    }
}

@Composable
private fun DrawerNavItem(
    item: DrawerItem,
    selected: Boolean,
    compact: Boolean,
    engineMode: EngineMode,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    val shape = RoundedCornerShape(16.dp)
    val highlight by animateFloatAsState(
        targetValue = if (selected) 1f else 0f,
        animationSpec = UacMotion.standard(),
        label = "drawer-highlight",
    )
    val background = if (highlight > 0f) {
        Brush.horizontalGradient(
            colors = listOf(
                DrawerBlue.copy(alpha = 0.18f * highlight),
                DrawerBlue.copy(alpha = 0.075f * highlight),
            ),
        )
    } else {
        Brush.horizontalGradient(listOf(Color.Transparent, Color.Transparent))
    }

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(if (compact) 35.dp else 46.dp)
            .clip(shape)
            .background(background)
            .then(
                if (highlight > 0f) Modifier.border(1.dp, DrawerBlue.copy(alpha = 0.19f * highlight), shape)
                else Modifier,
            )
            .clickable(enabled = enabled, role = Role.Button, onClick = onClick),
    ) {
        if (highlight > 0f) {
            Box(
                modifier = Modifier
                    .align(Alignment.CenterStart)
                    .width(3.dp)
                    .height(if (compact) 20.dp else 26.dp)
                    .background(colorBetween(Color.Transparent, DrawerBlue, highlight), RoundedCornerShape(50)),
            )
        }
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(
                    start = if (compact) 14.dp else 18.dp,
                    end = 12.dp,
                ),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Icon(
                imageVector = item.icon,
                contentDescription = null,
                tint = colorBetween(DrawerMuted, DrawerBlue, highlight),
                modifier = Modifier.size(if (compact) 18.dp else 22.dp),
            )
            Spacer(Modifier.width(if (compact) 11.dp else 14.dp))
            Text(
                text = homeText(
                    item.label,
                    when (item.destination) {
                        DrawerDestination.HOME -> "خانه"
                        DrawerDestination.ENGINE_PICKER -> "روش اتصال"
                        DrawerDestination.CONFIGS -> if (engineMode.isXray) "کانفیگ‌ها" else "انتخاب کشور"
                        DrawerDestination.SNI_SCANNER -> "اسکنر SNI"
                        DrawerDestination.SNI_MAKER -> "ساخت کانفیگ"
                        DrawerDestination.ROUTE_SPEED_TEST -> "تست سرعت مسیر"
                        DrawerDestination.LIVE_LOGS -> "لاگ‌ها"
                        DrawerDestination.APP_BYPASS -> "عبور انتخابی برنامه‌ها"
                        DrawerDestination.BATTERY -> "مدیریت مصرف باتری"
                        DrawerDestination.SETTINGS -> "تنظیمات کلی"
                        DrawerDestination.ADVANCED_SETTINGS -> "تنظیمات Xray"
                        DrawerDestination.POW_SETTINGS -> "تنظیمات PoW"
                        DrawerDestination.TOR_SETTINGS -> "تنظیمات Tor"
                        DrawerDestination.DIRECT_SETTINGS -> "تنظیمات Direct"
                        DrawerDestination.FOXY_SETTINGS -> "تنظیمات Foxy"
                        DrawerDestination.URNETWORK_SETTINGS -> "تنظیمات URnetwork"
                        DrawerDestination.SUPPORT -> "پشتیبانی"
                    },
                ),
                color = colorBetween(DrawerMuted, DrawerText, highlight),
                fontSize = if (compact) 12.5.sp else 14.sp,
                fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
                fontFamily = homeLocalizedFont(),
                style = LocalTextStyle.current.copy(textDirection = TextDirection.Content),
            )
        }
    }
}

@Composable
private fun DrawerSupportCard(
    compact: Boolean,
    enabled: Boolean = true,
    githubFocus: FocusRequester,
    downFocus: FocusRequester,
    upFocus: FocusRequester,
) {
    val context = androidx.compose.ui.platform.LocalContext.current
    val persian = LocalHomePersian.current
    val shape = RoundedCornerShape(16.dp)
    val textStyle = TextStyle(textDirection = if (persian) TextDirection.Rtl else TextDirection.Ltr)
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(DrawerBlue.copy(alpha = 0.06f))
            .border(1.dp, DrawerBlue.copy(alpha = 0.16f), shape)
            .focusRequester(githubFocus)
            .dpadMovesFocus(down = downFocus, up = upFocus)
            .keepFocusInDrawerHorizontally()
            .clickable(
                enabled = enabled,
                role = Role.Button,
                onClick = { openExternalLink(context, AppUpdateManager.REPOSITORY_URL) },
            )
            .padding(
                start = if (compact) 12.dp else 14.dp,
                end = 10.dp,
                top = if (compact) 7.dp else 10.dp,
                bottom = if (compact) 7.dp else 10.dp,
            ),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(if (compact) 28.dp else 32.dp)
                .background(DrawerBlue.copy(alpha = 0.12f), RoundedCornerShape(10.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Icon(
                imageVector = Icons.Outlined.StarOutline,
                contentDescription = null,
                tint = Color(0xFFAAD7FF),
                modifier = Modifier.size(if (compact) 16.dp else 18.dp),
            )
        }
        Spacer(Modifier.width(if (compact) 10.dp else 12.dp))
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = homeText("Enjoying the app?", "از برنامه راضی هستی؟"),
                color = DrawerText,
                fontSize = if (compact) 12.5.sp else 13.5.sp,
                fontWeight = FontWeight.Medium,
                fontFamily = homeLocalizedFont(),
                style = textStyle,
                modifier = Modifier.fillMaxWidth(),
            )
            Text(
                text = homeText("Support us with a star on GitHub", "با ستاره دادن در گیت‌هاب از ما حمایت کن"),
                color = DrawerMuted,
                fontSize = if (compact) 10.sp else 11.sp,
                lineHeight = if (compact) 14.sp else 16.sp,
                fontFamily = homeLocalizedFont(),
                style = textStyle,
                modifier = Modifier.fillMaxWidth(),
            )
        }
        Spacer(Modifier.width(6.dp))
        Icon(
            imageVector = if (persian) Icons.AutoMirrored.Outlined.KeyboardArrowLeft else Icons.AutoMirrored.Outlined.KeyboardArrowRight,
            contentDescription = null,
            tint = DrawerMuted,
            modifier = Modifier.size(if (compact) 18.dp else 20.dp),
        )
    }
}

@Composable
private fun DrawerLanguageRow(
    selectedLanguage: DrawerLanguage,
    onLanguageSelected: (DrawerLanguage) -> Unit,
    compact: Boolean,
    enabled: Boolean = true,
    languageFocus: FocusRequester,
    upFocus: FocusRequester,
) {
    val persianFocus = remember { FocusRequester() }
    val englishFocus = remember { FocusRequester() }
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .height(if (compact) 40.dp else 50.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Icon(
                imageVector = Icons.Outlined.Language,
                contentDescription = null,
                tint = Color(0xFFA9BAD0),
                modifier = Modifier.size(if (compact) 18.dp else 21.dp),
            )
            Spacer(Modifier.width(if (compact) 6.dp else 8.dp))
            Text(
                text = homeText("Language", "زبان"),
                color = Color(0xFFC8D4E5),
                fontSize = if (compact) 11.sp else 12.5.sp,
                fontWeight = FontWeight.Medium,
                fontFamily = homeLocalizedFont(),
            )
        }

        Row(
            modifier = Modifier
                .width(if (compact) 126.dp else 142.dp)
                .height(if (compact) 31.dp else 36.dp)
                .clip(RoundedCornerShape(12.dp))
                .background(
                    if (com.uacspoofer.mobile.ui.theme.UacThemeState.isNeon) {
                        com.uacspoofer.mobile.ui.theme.UacColors.Surface
                    } else {
                        Color(0xFF07111F)
                    },
                )
                .border(
                    1.dp,
                    if (com.uacspoofer.mobile.ui.theme.UacThemeState.isNeon) {
                        com.uacspoofer.mobile.ui.theme.UacColors.CardBorder
                    } else {
                        Color(0x393B5875)
                    },
                    RoundedCornerShape(12.dp),
                )
                .padding(3.dp),
        ) {
            LanguageSegment(
                text = "فارسی",
                selected = selectedLanguage == DrawerLanguage.PERSIAN,
                compact = compact,
                localizedFont = true,
                onClick = { onLanguageSelected(DrawerLanguage.PERSIAN) },
                enabled = enabled,
                modifier = Modifier
                    .weight(1f)
                    .focusRequester(persianFocus)
                    .then(
                        if (selectedLanguage == DrawerLanguage.PERSIAN) {
                            Modifier.focusRequester(languageFocus)
                        } else {
                            Modifier
                        },
                    )
                    .drawerLanguageDpad(right = englishFocus)
                    .dpadMovesFocus(up = upFocus),
            )
            LanguageSegment(
                text = "English",
                selected = selectedLanguage == DrawerLanguage.ENGLISH,
                compact = compact,
                localizedFont = false,
                onClick = { onLanguageSelected(DrawerLanguage.ENGLISH) },
                enabled = enabled,
                modifier = Modifier
                    .weight(1f)
                    .focusRequester(englishFocus)
                    .then(
                        if (selectedLanguage == DrawerLanguage.ENGLISH) {
                            Modifier.focusRequester(languageFocus)
                        } else {
                            Modifier
                        },
                    )
                    .drawerLanguageDpad(left = persianFocus)
                    .dpadMovesFocus(up = upFocus),
            )
        }
    }
}

@Composable
private fun LanguageSegment(
    text: String,
    selected: Boolean,
    compact: Boolean,
    localizedFont: Boolean,
    onClick: () -> Unit,
    enabled: Boolean = true,
    modifier: Modifier = Modifier,
) {
    Box(
        modifier = modifier
            .fillMaxHeight()
            .clip(RoundedCornerShape(9.dp))
            .background(if (selected) DrawerBlue.copy(alpha = 0.88f) else Color.Transparent)
            .clickable(enabled = enabled, role = Role.RadioButton, onClick = onClick),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            color = if (selected) Color.White else DrawerMuted,
            fontSize = if (compact) 9.sp else 10.5.sp,
            fontWeight = if (selected) FontWeight.Medium else FontWeight.Normal,
            fontFamily = if (localizedFont) homeLocalizedFont() else null,
            maxLines = 1,
        )
    }
}
