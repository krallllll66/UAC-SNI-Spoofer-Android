// Foxy settings: account creation/sign-in (Firefox account in a WebView), usage, exit country.
// Foxy transport ported from MSN-GUARD (AGPL-3.0).
package com.uacspoofer.mobile.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.OutlinedButton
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.engine.foxy.FoxySettings
import com.uacspoofer.mobile.engine.foxy.FoxyBrowserLogin
import com.uacspoofer.mobile.engine.foxy.FoxyTunnel
import com.uacspoofer.mobile.engine.foxy.GUARDIAN_ENDPOINT_DEFAULT
import com.uacspoofer.mobile.engine.foxy.GuardianClient
import com.uacspoofer.mobile.engine.foxy.ServerListClient
import com.uacspoofer.mobile.engine.foxy.VpnCountry
import com.uacspoofer.mobile.engine.foxy.countryCodeToEmojiFlag
import com.uacspoofer.mobile.ui.theme.UacColors
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private fun Context.findActivity(): Activity? {
    var c: Context? = this
    while (c is ContextWrapper) {
        if (c is Activity) return c
        c = c.baseContext
    }
    return null
}

private fun formatBytes(value: Long): String {
    val units = arrayOf("B", "KB", "MB", "GB", "TB")
    var v = value.toDouble()
    var i = 0
    while (v >= 1024 && i < units.lastIndex) { v /= 1024; i++ }
    return String.format(java.util.Locale.US, "%.1f %s", v, units[i])
}

@Composable
internal fun FoxySettingsScreen(onBack: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var signedIn by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf("") }
    var usage by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var countries by remember { mutableStateOf<List<VpnCountry>>(emptyList()) }
    var selected by remember { mutableStateOf(FoxySettings.selectedCountryCode(context)) }

    LaunchedEffect(Unit) {
        while (true) {
            signedIn = withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching { FoxyTunnel.tokenStore(context).hasStoredSession() }.getOrDefault(false)
            }
            kotlinx.coroutines.delay(3000)
        }
    }
    var email by remember { mutableStateOf("") }
    suspend fun loadUsage() {
        busy = true
        usage = runCatching {
            val auth = FoxyTunnel.ensureAccessToken(context)
            val e = GuardianClient().fetchUserInfo(GUARDIAN_ENDPOINT_DEFAULT, auth.accessToken)
            buildString {
                if (e.uid.isNotBlank()) append("شناسه حساب: ").append(e.uid.take(12)).append("…\n")
                append(if (e.subscribed) "حساب: فعال (اشتراک)" else if (e.limitedBandwidth) "حساب: فعال (پلن رایگان، حجم محدود)" else "حساب: فعال")
                if (e.limitedBandwidth) append("\nسقف: ").append(e.maxBytes?.let(::formatBytes) ?: "نامشخص")
                e.quotaRemaining?.let { append("\nباقی‌مانده: ").append(formatBytes(it)) }
                if (!e.limitedBandwidth && e.quotaRemaining == null) append("\nحجم باقی‌مانده هنوز از سرور نیامده")
            }
        }.getOrElse { "دریافت حجم ناموفق: ${it.message.orEmpty()}" }
        busy = false
    }
    LaunchedEffect(signedIn) {
        email = if (signedIn) {
            withContext(kotlinx.coroutines.Dispatchers.IO) { FoxyTunnel.tokenStore(context).savedEmail.orEmpty() }
        } else ""
        if (signedIn) loadUsage() else usage = ""
    }
    LaunchedEffect(signedIn) {
        countries = runCatching { ServerListClient(context).fetchCountries() }.getOrDefault(emptyList())
            .sortedBy { it.name }
    }

    Column(
        Modifier
            .fillMaxSize()
            .padding(WindowInsets.safeDrawing.asPaddingValues())
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, null, tint = UacColors.TextPrimary) }
            Text("Foxy", color = UacColors.TextPrimary, fontSize = 20.sp, fontWeight = FontWeight.Bold)
        }
        Card {
            Text("حساب", color = UacColors.TextSecondary, fontSize = 12.sp)
            Text(
                if (signedIn) "وارد شده‌ای" + (if (email.isNotBlank()) "\n$email" else "") else "وارد نشده‌ای",
                color = UacColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold,
            )
            Text(
                "ساخت حساب و ورود از صفحه‌ی رسمی Firefox انجام می‌شود (ساخت حساب جدید یا ورود با حساب موجود).",
                color = UacColors.TextSecondary, fontSize = 12.sp,
            )
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = {
                    val activity = context.findActivity()
                    if (activity == null) { message = "صفحه‌ی ورود باز نشد"; return@Button }
                    FoxyBrowserLogin.show(activity) { result ->
                        scope.launch {
                            signedIn = withContext(kotlinx.coroutines.Dispatchers.IO) {
                                runCatching { FoxyTunnel.tokenStore(context).hasStoredSession() }.getOrDefault(false)
                            }
                        }
                        message = if (result.isSuccess) "ورود انجام شد" else
                            "ورود کامل نشد: ${result.exceptionOrNull()?.message.orEmpty()}"
                    }
                }) { Text(if (signedIn) "ورود دوباره" else "ساخت حساب / ورود") }
                if (signedIn) {
                    OutlinedButton(onClick = {
                        FoxyTunnel.signOut(context)
                        signedIn = false; usage = ""; message = "خارج شدی"
                    }) { Text("خروج") }
                }
            }
        }
        Card {
            Text("حجم مصرفی", color = UacColors.TextSecondary, fontSize = 12.sp)
            if (usage.isNotEmpty()) {
                Text(usage, color = UacColors.TextPrimary, fontSize = 14.sp)
            }
            Button(enabled = signedIn && !busy, onClick = { scope.launch { loadUsage() } }) {
                Text(if (busy) "در حال دریافت…" else "به‌روزرسانی حجم")
            }
        }
        Card {
            Text("ترکیب با WARP", color = UacColors.TextSecondary, fontSize = 12.sp)
            Text(
                "اگر اتصال Foxy محدود شد، ترافیک Foxy از داخل WARP عبور می‌کند. بدون تأثیر بر بقیه روش‌ها.",
                color = UacColors.TextSecondary, fontSize = 12.sp,
            )
            var warpMode by remember { mutableStateOf(FoxySettings.warpMode(context)) }
            listOf(
                "off" to "خاموش",
                "auto" to "فقط وقتی Foxy محدود شد",
                "always" to "همیشه",
            ).forEach { (key, label) ->
                OutlinedButton(
                    onClick = { warpMode = key; FoxySettings.saveWarpMode(context, key) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(label + if (warpMode == key) "  ✓" else "") }
            }
        }
        Card {
            Text("تنظیمات اتصال", color = UacColors.TextSecondary, fontSize = 12.sp)
            Text(
                "تقسیم هلو TLS نام سرور موزیلا را از فیلتر پنهان می‌کند. فقط روی اتصال بعدی اثر دارد.",
                color = UacColors.TextSecondary, fontSize = 12.sp,
            )
            var split by remember { mutableStateOf(FoxySettings.tlsSplitMode(context)) }
            listOf(
                FoxySettings.TlsSplitMode.OFF to "خاموش",
                FoxySettings.TlsSplitMode.FIRST_BYTE to "فقط بایت اول",
                FoxySettings.TlsSplitMode.SNI to "تقسیم SNI (بهترین)",
            ).forEach { (mode, label) ->
                OutlinedButton(
                    onClick = { split = mode; FoxySettings.saveTlsSplitMode(context, mode) },
                    modifier = Modifier.fillMaxWidth(),
                ) { Text(label + if (split == mode) "  ✓" else "") }
            }
            var attempts by remember { mutableStateOf(FoxySettings.edgeAttempts(context)) }
            SettingStepper("تعداد تلاش روی سرورها (بیشتر = شانس بالاتر روی شبکه‌های شلوغ)", attempts, 1, 12) {
                attempts = it; FoxySettings.saveEdgeAttempts(context, it)
            }
            var streams by remember { mutableStateOf(FoxySettings.multiplexStreams(context)) }
            SettingStepper("تعداد استریم همزمان روی هر سرور", streams, 1, 64) {
                streams = it; FoxySettings.saveMultiplexStreams(context, it)
            }
        }
        Card {
            Text("کشور خروجی", color = UacColors.TextSecondary, fontSize = 12.sp)
            val items = listOf<VpnCountry?>(null) + countries
            items.forEach { c ->
                val code = c?.code
                val on = selected == code
                OutlinedButton(
                    onClick = { selected = code; FoxySettings.saveSelectedCountryCode(context, code) },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        (if (c == null) "خودکار (سریع‌ترین)" else "${countryCodeToEmojiFlag(c.code)} ${c.name}") +
                            if (on) "  ✓" else "",
                    )
                }
            }
            if (countries.isEmpty()) Text("فهرست کشورها بعد از ورود و اتصال اینترنت بارگذاری می‌شود.", color = UacColors.TextSecondary, fontSize = 12.sp)
        }
        if (message.isNotEmpty()) Text(message, color = UacColors.TextSecondary, fontSize = 12.sp)
    }
}

@Composable
private fun SettingStepper(label: String, value: Int, min: Int, max: Int, onChange: (Int) -> Unit) {
    Text(label, color = UacColors.TextPrimary, fontSize = 13.sp)
    Row(
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        OutlinedButton(enabled = value > min, onClick = { onChange((value - 1).coerceAtLeast(min)) }) { Text("−") }
        Text(value.toString(), color = UacColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
        OutlinedButton(enabled = value < max, onClick = { onChange((value + 1).coerceAtMost(max)) }) { Text("+") }
    }
}

@Composable
private fun Card(content: @Composable () -> Unit) {
    Column(
        Modifier
            .fillMaxWidth()
            .background(UacColors.Surface, RoundedCornerShape(18.dp))
            .border(1.dp, UacColors.CardBorder, RoundedCornerShape(18.dp))
            .padding(14.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) { content() }
}
