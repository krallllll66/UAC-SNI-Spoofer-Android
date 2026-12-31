// Connection method page.
package com.uacspoofer.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Public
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.core.VpnController
import com.uacspoofer.mobile.engine.EngineMode
import com.uacspoofer.mobile.engine.EngineModeChangeResult
import com.uacspoofer.mobile.engine.EngineModeStore
import com.uacspoofer.mobile.engine.canChangeEngineMode
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withTimeoutOrNull

/** Connection method list: it used to be a rail beside the connect button on the home page. */
@Composable
internal fun EnginePickerScreen(onMenuClick: () -> Unit, onOpenSettings: (DrawerDestination) -> Unit = {}) {
    val context = LocalContext.current.applicationContext
    val store = remember(context) { EngineModeStore.get(context) }
    val selected by store.mode.collectAsStateWithLifecycle()
    var pending by remember { mutableStateOf<EngineMode?>(null) }
    val accent = styleTokens()?.gradientEnd ?: UacColors.ConnectingCyan

    LaunchedEffect(pending) {
        val target = pending ?: return@LaunchedEffect
        if (target == store.snapshot()) {
            pending = null
            return@LaunchedEffect
        }
        val state = ConnectionStateStore.state.value
        val reconnect = state == ConnectionState.CONNECTED || state == ConnectionState.CONNECTING
        if (reconnect) {
            ConnectionStateStore.tryBeginDisconnect()
            runCatching { VpnController.stop(context) }
            val settled = withTimeoutOrNull(15_000L) {
                ConnectionStateStore.state.first { canChangeEngineMode(it) }
            }
            if (settled == null) {
                pending = null
                return@LaunchedEffect
            }
        }
        if (store.setMode(target) == EngineModeChangeResult.APPLIED && reconnect) {
            delay(250)
            VpnController.start(context)
        }
        pending = null
    }

    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = homeText("Connection method", "روش اتصال"),
                    subtitle = homeText("Pick how SCD-COR connects", "روش اتصال را انتخاب کنید"),
                    icon = Icons.Outlined.Public,
                    accent = accent,
                    onMenuClick = onMenuClick,
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            item {
                PowCard {
                    Column(
                        modifier = Modifier.padding(14.dp).selectableGroup(),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        EngineMode.entries.forEach { mode ->
                            val on = mode == selected
                            val shape = RoundedCornerShape(14.dp)
                            val (about, settingsPage) = when (mode) {
                                EngineMode.XRAY_CF -> homeText("Configs through Cloudflare / V2Ray", "کانفیگ‌ها از طریق کلودفلر / V2Ray") to DrawerDestination.ADVANCED_SETTINGS
                                EngineMode.TOR_WEBTUNNEL -> homeText("Tor with bridges", "تور با پل‌ها") to DrawerDestination.TOR_SETTINGS
                                EngineMode.UAC_POW -> homeText("Automatic, tries many routes at once", "خودکار، چند مسیر را هم‌زمان امتحان می‌کند") to DrawerDestination.POW_SETTINGS
                                EngineMode.UAC_DIRECT -> homeText("Direct lanes and WireGuard", "مسیرهای دایرکت و وایرگارد") to DrawerDestination.DIRECT_SETTINGS
                                EngineMode.FOXY -> homeText("Account-based relay", "رله با حساب کاربری") to DrawerDestination.FOXY_SETTINGS
                                EngineMode.AMNEZIA -> homeText("AmneziaWG and WireGuard, free servers inside", "امنزیا و وایرگارد، سرورهای رایگان داخلش") to DrawerDestination.AMNEZIA_SETTINGS
                                EngineMode.WARP -> homeText("Free Cloudflare account made inside the app", "حساب رایگان کلودفلر، ساخته‌شده داخل برنامه") to DrawerDestination.WARP_SETTINGS
                                EngineMode.URNETWORK -> homeText("Provider network, account made for you", "شبکه ارائه‌دهندگان، حساب خودکار") to DrawerDestination.URNETWORK_SETTINGS
                            }
                            Row(
                                Modifier
                                    .fillMaxWidth()
                                    .heightIn(min = 64.dp)
                                    .clip(shape)
                                    .background(if (on) accent.copy(alpha = 0.15f) else UacColors.Surface)
                                    .border(1.dp, if (on) accent else UacColors.CardBorder, shape)
                                    .selectable(on, role = Role.RadioButton) {
                                        if (pending == null && mode != store.snapshot()) {
                                            if (canChangeEngineMode(ConnectionStateStore.state.value)) {
                                                store.setMode(mode)
                                            } else {
                                                pending = mode
                                            }
                                        }
                                    }
                                    .padding(start = 14.dp, top = 8.dp, bottom = 8.dp, end = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                Column(Modifier.weight(1f)) {
                                    Text(
                                        mode.displayName(),
                                        color = if (on) accent else UacColors.TextPrimary,
                                        fontSize = 15.sp,
                                        fontWeight = if (on) FontWeight.SemiBold else FontWeight.Medium,
                                        fontFamily = homeLocalizedFont(),
                                    )
                                    Text(about, color = UacColors.TextSecondary, fontSize = 11.5.sp, fontFamily = homeLocalizedFont())
                                }
                                Text(
                                    homeText("Settings", "تنظیمات"),
                                    color = accent, fontSize = 12.sp, fontWeight = FontWeight.Medium,
                                    modifier = Modifier
                                        .clip(RoundedCornerShape(10.dp))
                                        .clickable { onOpenSettings(settingsPage) }
                                        .padding(horizontal = 10.dp, vertical = 10.dp),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}
