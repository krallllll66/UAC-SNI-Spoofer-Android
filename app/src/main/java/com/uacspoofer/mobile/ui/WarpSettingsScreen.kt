// WARP method page: free account made in the app, switches, and this method's own log.
package com.uacspoofer.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Cloud
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.method.AmneziaSettings
import com.uacspoofer.mobile.engine.method.WarpAccount
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun WarpSettingsScreen(onMenuClick: () -> Unit) {
    val accent = styleTokens()?.gradientEnd ?: UacColors.ConnectingCyan
    val context = LocalContext.current.applicationContext
    val scope = rememberCoroutineScope()
    var account by remember { mutableStateOf(WarpAccount.load(context)) }
    var status by remember { mutableStateOf("") }
    var obf by remember { mutableStateOf(AmneziaSettings.obfuscate(context)) }
    val entries by AppLogRepository.entries.collectAsStateWithLifecycle()
    val mine = entries.filter { it.source == LogSource.METHOD && it.message.startsWith("[warp]") }.takeLast(60).reversed()
    val tMaking = homeText("Making account…", "در حال ساخت حساب…")
    val tFail = homeText("Could not make an account", "ساخت حساب ناموفق بود")

    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = "WARP",
                    subtitle = homeText("Free account, made inside the app", "حساب رایگان، ساخته‌شده داخل برنامه"),
                    icon = Icons.Outlined.Cloud,
                    accent = accent,
                    onMenuClick = onMenuClick,
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            item {
                Column(
                    Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    Text(
                        if (account != null) homeText("Account ready", "حساب آماده است") else homeText("No account yet — one is made when you connect", "هنوز حسابی نیست؛ با اولین اتصال ساخته می‌شود"),
                        fontSize = 15.sp, color = UacColors.TextPrimary,
                    )
                    if (status.isNotEmpty()) Text(status, fontSize = 12.sp, color = UacColors.TextSecondary)
                    Text(
                        homeText("New account", "ساخت حساب جدید"),
                        fontSize = 13.sp, color = Color.White,
                        modifier = Modifier
                            .background(accent.copy(alpha = 0.55f), RoundedCornerShape(50))
                            .clickable {
                                scope.launch {
                                    status = tMaking
                                    val r = withContext(Dispatchers.IO) { runCatching { WarpAccount.forget(context); WarpAccount.create(context) } }
                                    account = r.getOrNull()
                                    status = if (r.isSuccess) "" else tFail + ": " + (r.exceptionOrNull()?.message ?: "")
                                }
                            }
                            .padding(horizontal = 16.dp, vertical = 9.dp),
                    )
                }
            }
            item {
                Row(
                    Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape).padding(14.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f).padding(end = 10.dp)) {
                        Text(homeText("Obfuscation", "مبهم‌سازی"), fontSize = 14.sp, color = UacColors.TextPrimary)
                        Text(homeText("Extra packets hide the handshake from filters", "بسته‌های اضافی، دست‌دادن را از فیلتر پنهان می‌کنند"), fontSize = 11.sp, color = UacColors.TextSecondary)
                    }
                    Switch(checked = obf, onCheckedChange = { obf = it; AmneziaSettings.set(context, "obfuscate", it) })
                }
            }
            item {
                Column(
                    Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape).padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    Text(homeText("WARP log", "لاگ WARP"), fontSize = 15.sp, color = UacColors.TextPrimary)
                    if (mine.isEmpty()) Text(homeText("Nothing yet", "هنوز چیزی ثبت نشده"), fontSize = 12.sp, color = UacColors.TextSecondary)
                    mine.forEach { Text(it.message.removePrefix("[warp] "), fontSize = 11.sp, color = UacColors.TextSecondary) }
                }
            }
        }
    }
}
