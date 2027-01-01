// WARP page: the plain Cloudflare WARP account and endpoint.
package com.uacspoofer.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.engine.method.WarpAccount
import com.uacspoofer.mobile.engine.method.WarpPlus
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch

@Composable
internal fun WarpPlusScreen(onMenuClick: () -> Unit) {
    val accent = styleTokens()?.gradientEnd ?: UacColors.ConnectingCyan
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var account by remember { mutableStateOf(WarpAccount.load(context)) }
    var endpoint by remember { mutableStateOf(WarpPlus.savedEndpoint(context)) }
    var busy by remember { mutableStateOf("") }
    val tBusyAcc = homeText("Creating a free WARP account…", "ساخت حساب رایگان WARP…")
    val tBusyEp = homeText("Finding a WARP endpoint…", "یافتن نقطه‌ی WARP…")
    val tFail = homeText("Failed", "ناموفق بود")

    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = "WARP",
                    subtitle = homeText("Cloudflare WARP", "وارپ کلادفلر"),
                    icon = Icons.Outlined.Shield,
                    accent = accent,
                    onMenuClick = onMenuClick,
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            item {
                Column(
                    Modifier.fillMaxWidth().background(Color(0x22FFFFFF), RoundedCornerShape(14.dp)).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(
                        if (account != null) homeText("Free account ready", "حساب رایگان آماده است") else homeText("No account yet (created on first connect)", "هنوز حسابی نیست (با اولین اتصال ساخته می‌شود)"),
                        fontSize = 15.sp, color = UacColors.TextPrimary,
                    )
                    Text(
                        endpoint?.let { "${it.first}:${it.second}" } ?: homeText("Endpoint: found on connect", "نقطه‌ی اتصال: هنگام اتصال پیدا می‌شود"),
                        fontSize = 12.sp, color = UacColors.TextSecondary,
                    )
                    if (busy.isNotEmpty()) {
                        Text(busy, fontSize = 12.sp, color = accent)
                        LinearProgressIndicator(Modifier.fillMaxWidth(), color = accent)
                    }
                }
            }
            item {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AmzChip(homeText("New account", "حساب جدید"), false, accent) {
                        if (busy.isEmpty()) scope.launch {
                            busy = tBusyAcc
                            WarpAccount.forget(context)
                            account = runCatching { kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) { WarpAccount.create(context) } }.getOrNull()
                            if (account == null) busy = tFail else busy = ""
                        }
                    }
                    AmzChip(homeText("Find new endpoint", "نقطه‌ی جدید"), false, accent) {
                        val acc = account
                        if (busy.isEmpty() && acc != null) scope.launch {
                            busy = tBusyEp
                            WarpPlus.forgetEndpoint(context)
                            endpoint = WarpPlus.ensureEndpoint(context, acc) { }
                            busy = if (endpoint == null) tFail else ""
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AmzChip(text: String, selected: Boolean, accent: Color, onClick: () -> Unit) {
    Text(
        text,
        fontSize = 13.sp,
        color = if (selected) Color.White else UacColors.TextPrimary,
        modifier = Modifier
            .background(if (selected) accent.copy(alpha = 0.55f) else Color(0x22FFFFFF), RoundedCornerShape(50))
            .clickable(onClick = onClick)
            .padding(horizontal = 14.dp, vertical = 9.dp),
    )
}
