// WARP+ page: free server list (auto-refreshed), per-server test, countries, fastest.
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
import com.uacspoofer.mobile.engine.method.AmneziaServerStore
import com.uacspoofer.mobile.engine.method.AmneziaSettings
import com.uacspoofer.mobile.engine.method.AmzServer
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
    var servers by remember { mutableStateOf(AmneziaServerStore.load(context)) }
    var selected by remember { mutableStateOf(AmneziaServerStore.selected(context)) }
    var query by remember { mutableStateOf("") }
    var tab by remember { mutableStateOf(0) }
    var cc by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf("") }
    var progress by remember { mutableStateOf(-1f) }
    var lastLine by remember { mutableStateOf("") }
    var job by remember { mutableStateOf<Job?>(null) }

    val tUpdating = homeText("Updating servers…", "در حال دریافت سرورهای جدید…")
    val tAcc = homeText("Creating free WARP account…", "ساخت حساب رایگان WARP…")
    val tFail = homeText("WARP account failed", "ساخت حساب WARP ناموفق بود")
    val tEp = homeText("Finding a WARP endpoint…", "یافتن نقطه‌ی WARP…")
    val tTesting = homeText("Testing", "تست")
    val tDead = homeText("dead / no data", "مرده / بدون داده")

    fun refresh() {
        if (job?.isActive == true) return
        job = scope.launch {
            busy = tUpdating
            runCatching { servers = AmneziaServerStore.refresh(context) { } }
            busy = ""
        }
    }

    fun testList(list: List<AmzServer>) {
        if (job?.isActive == true) { job?.cancel(); return }
        job = scope.launch {
            var n = 0
            progress = 0f
            busy = tAcc
            val acc = runCatching {
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                    WarpAccount.load(context) ?: WarpAccount.create(context)
                }
            }.getOrNull()
            if (acc == null) { busy = ""; progress = -1f; lastLine = tFail; return@launch }
            busy = tEp
            val ep = WarpPlus.savedEndpoint(context) ?: WarpPlus.ensureEndpoint(context, acc) { }
            for (s in list) {
                n++
                busy = "$tTesting $n / ${list.size}  ${s.name}"
                val r = WarpPlus.test(context, acc, ep, s)
                val p = r.ping
                servers = servers.mapNotNull {
                    if (it.id != s.id) it else {
                        val f = if (p >= 0) 0 else it.fails + 1
                        if (f >= 3 && AmneziaSettings.autoRemove(context) && !it.mine) null
                        else it.copy(ping = p, fails = f, cc = r.cc ?: it.cc, via = r.via)
                    }
                }
                AmneziaServerStore.save(context, servers)
                lastLine = s.name + "  " + (if (p >= 0) "$p ms" else tDead)
                progress = n.toFloat() / list.size
            }
            progress = -1f
            busy = ""
        }
    }

    LaunchedEffect(Unit) { refresh() }

    val countries = servers.groupBy { it.cc }.entries.sortedByDescending { it.value.size }
    val shown = servers.filter { s ->
        (tab == 0 || (tab == 1 && s.via == 1) || (tab == 2 && s.via == 2)) &&
            (cc == null || s.cc == cc) &&
            (query.isBlank() || s.name.contains(query, ignoreCase = true))
    }
    val grouped = shown.groupBy { it.cc }.entries
        .sortedBy { e -> e.value.minOf { if (it.ping >= 0) it.ping else Int.MAX_VALUE } }

    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = "WARP+",
                    subtitle = homeText("${servers.size} servers", "${servers.size} سرور"),
                    icon = Icons.Outlined.Shield,
                    accent = accent,
                    onMenuClick = onMenuClick,
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            item {
                OutlinedTextField(
                    value = query,
                    onValueChange = { query = it },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    placeholder = { Text(homeText("Search servers", "جستجوی سرور")) },
                )
            }
            item {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AmzChip(homeText("All", "همه"), tab == 0, accent) { tab = 0 }
                    AmzChip(homeText("Direct", "مستقیم"), tab == 1, accent) { tab = 1 }
                    AmzChip(homeText("Via WARP", "با WARP"), tab == 2, accent) { tab = 2 }
                }
            }
            item {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    AmzChip(homeText("All countries", "همه‌ی کشورها"), cc == null, accent) { cc = null }
                    countries.forEach { (code, list) ->
                        AmzChip("${AmneziaServerStore.flag(code)} ${countryName(code)} · ${list.size}", cc == code, accent) { cc = code }
                    }
                }
            }
            item {
                Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (job?.isActive == true) {
                        AmzChip(homeText("Stop", "توقف"), true, Color(0xFFFF6B6B)) { job?.cancel(); busy = ""; progress = -1f }
                    }
                    AmzChip(homeText("Test best", "تست بهترین‌ها"), false, accent) {
                        testList(servers.filter { it.ping != -2 }.sortedWith(compareByDescending<AmzServer> { it.ping >= 0 }.thenByDescending { it.via == 1 }).take(20))
                    }
                    if (cc != null) {
                        AmzChip(homeText("Test this country", "تست این کشور"), true, accent) {
                            testList(servers.filter { it.cc == cc })
                        }
                    }
                    AmzChip(homeText("Test all", "تست همه"), false, accent) { testList(servers) }
                    AmzChip(homeText("Remove dead", "حذف مرده‌ها"), false, accent) {
                        servers = servers.filter { it.ping != -2 }
                        AmneziaServerStore.save(context, servers)
                    }
                    AmzChip(homeText("Refresh", "تازه‌سازی"), false, accent) { refresh() }
                }
            }
            if (busy.isNotEmpty()) {
                item {
                    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(busy, fontSize = 12.sp, color = UacColors.TextSecondary, maxLines = 1)
                        if (progress >= 0f) {
                            LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
                            if (lastLine.isNotEmpty()) Text(lastLine, fontSize = 11.sp, color = UacColors.TextSecondary, maxLines = 1)
                        } else {
                            LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
                        }
                    }
                }
            }
            item {
                val fastest = servers.filter { it.ping >= 0 && (cc == null || it.cc == cc) }.minByOrNull { it.ping }
                val key = if (cc == null) null else "cc:$cc"
                Row(
                    Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape)
                        .clickable { selected = key; AmneziaServerStore.select(context, key) }
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column {
                        Text(
                            if (cc == null) homeText("Fastest server", "سریع‌ترین سرور")
                            else homeText("Connect to the fastest in this country", "اتصال به سریع‌ترین سرور همین دسته") + " " + AmneziaServerStore.flag(cc!!),
                            fontSize = 15.sp, color = UacColors.TextPrimary,
                        )
                        Text(
                            if (selected == key) homeText("Automatic, by real latency", "خودکار، بر اساس دیلی واقعی")
                            else homeText("Tap to choose", "برای انتخاب بزنید"),
                            fontSize = 12.sp, color = UacColors.TextSecondary,
                        )
                    }
                    Text(
                        if (selected == key && fastest != null) "${fastest.ping} ms" else "",
                        fontSize = 13.sp, color = accent,
                    )
                }
            }
            grouped.forEach { (code, list) ->
                item(key = "h-$code") {
                    Row(Modifier.fillMaxWidth().padding(top = 6.dp), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text("${AmneziaServerStore.flag(code)} ${countryName(code)}", fontSize = 14.sp, color = UacColors.TextPrimary)
                        Text(
                            homeText("${list.size} servers", "${list.size} سرور"),
                            fontSize = 12.sp, color = UacColors.TextSecondary,
                        )
                    }
                }
                items(list.sortedBy { if (it.ping >= 0) it.ping else Int.MAX_VALUE }, key = { it.id }) { s ->
                    ServerRow(s, s.id == selected, accent) {
                        selected = s.id
                        AmneziaServerStore.select(context, s.id)
                    }
                }
            }
            item {
                var obf by remember { mutableStateOf(AmneziaSettings.obfuscate(context)) }
                var auto by remember { mutableStateOf(AmneziaSettings.autoRemove(context)) }
                var next by remember { mutableStateOf(AmneziaSettings.tryNext(context)) }
                Column(verticalArrangement = Arrangement.spacedBy(8.dp), modifier = Modifier.padding(top = 10.dp)) {
                    SwitchRow(homeText("Amnezia obfuscation", "مبهم‌سازی آمنزیا"), homeText("Extra packets hide the WireGuard handshake from filters", "بسته‌های اضافی، دست‌دادن وایرگارد را از فیلتر پنهان می‌کنند"), obf) { obf = it; AmneziaSettings.set(context, "obfuscate", it) }
                    SwitchRow(homeText("Auto-remove dead servers", "حذف خودکار سرورهای مرده"), homeText("After 3 failed tests in a row", "بعد از ۳ تست ناموفق پشت سر هم"), auto) { auto = it; AmneziaSettings.set(context, "auto_remove", it) }
                    SwitchRow(homeText("Try the next server on failure", "اگر سروری وصل نشد، سرور بعدی امتحان شود"), "", next) { next = it; AmneziaSettings.set(context, "try_next", it) }
                    Text(homeText("A server's country is read from its name first; after a test the real exit country is measured and the server moves to it.", "کشور هر سرور اول از اسمش خوانده می‌شود. بعد از تست، کشور واقعی خروجی اندازه گرفته می‌شود و سرور به همان کشور منتقل می‌شود."), fontSize = 11.sp, color = UacColors.TextSecondary)
                }
            }
            if (servers.isEmpty() && busy.isEmpty()) {
                item { Text(homeText("No servers yet. Check your connection and tap Refresh.", "هنوز سروری نیست. اینترنت را بررسی و «تازه‌سازی» را بزنید."), fontSize = 12.sp, color = UacColors.TextSecondary) }
            }
        }
    }
}

private fun countryName(cc: String): String =
    if (cc == "??") "نامشخص" else java.util.Locale("", cc).getDisplayCountry(java.util.Locale("fa")).ifBlank { cc }

@Composable
private fun SwitchRow(title: String, desc: String, value: Boolean, onChange: (Boolean) -> Unit) {
    Row(
        Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape).padding(14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f).padding(end = 10.dp)) {
            Text(title, fontSize = 14.sp, color = UacColors.TextPrimary)
            Text(desc, fontSize = 11.sp, color = UacColors.TextSecondary)
        }
        Switch(checked = value, onCheckedChange = onChange)
    }
}

@Composable
private fun ServerRow(s: AmzServer, isSelected: Boolean, accent: Color, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth()
            .background(ToolCardBrush, ToolCardShape)
            .clickable(onClick = onClick)
            .padding(14.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(Modifier.weight(1f)) {
            Text(
                (if (isSelected) "✓ " else "") + s.name,
                fontSize = 14.sp, maxLines = 1,
                color = if (isSelected) accent else UacColors.TextPrimary,
            )
            Text((if (s.kind == 1) "OpenVPN" else if (s.awg) "AmneziaWG" else "WireGuard") + when (s.via) { 1 -> " · مستقیم"; 2 -> " · با WARP"; else -> "" }, fontSize = 11.sp, color = UacColors.TextSecondary)
        }
        val (txt, col) = when {
            s.ping == -2 -> homeText("dead", "مرده") to Color(0xFFFF6B6B)
            s.ping < 0 -> "—" to UacColors.TextSecondary
            s.ping < 500 -> "${s.ping} ms" to Color(0xFF5BE49B)
            s.ping < 1000 -> "${s.ping} ms" to Color(0xFFFFD54F)
            else -> "${s.ping} ms" to Color(0xFFFFA040)
        }
        Text(txt, fontSize = 13.sp, color = col)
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
