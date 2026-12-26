// URnetwork settings: exit location, ad blocker, DNS, routing lists, account, usage and live status.
// Choices and flows ported from MLM VPN (GPL-3.0, github.com/mlmvpn/mlmvpn_android).
package com.uacspoofer.mobile.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.core.ConnectionState
import com.uacspoofer.mobile.core.ConnectionStateStore
import com.uacspoofer.mobile.engine.urnetwork.UrnetworkCore
import com.uacspoofer.mobile.engine.urnetwork.UrnetworkSettings
import com.uacspoofer.mobile.engine.urnetwork.UrnetworkStatusStore
import com.uacspoofer.mobile.engine.urnetwork.UrnetworkUsage
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject

private data class UrLocation(val id: String, val name: String, val code: String, val providers: Int)

private enum class UrPage { MAIN, LOCATIONS, RESTORE }

private fun parseLocations(json: JSONObject): List<UrLocation> {
    val arr = json.optJSONArray("locations") ?: JSONArray()
    return (0 until arr.length()).mapNotNull { i ->
        val o = arr.optJSONObject(i) ?: return@mapNotNull null
        if (o.optString("location_type") != "country") return@mapNotNull null
        val id = o.optString("location_id").ifBlank { return@mapNotNull null }
        val code = o.optString("country_code").ifBlank { return@mapNotNull null }
        UrLocation(id, o.optString("name").ifBlank { code.uppercase() }, code.lowercase(), o.optInt("provider_count"))
    }.filter { it.providers > 0 }.sortedByDescending { it.providers }
}

private fun flagOf(code: String): String {
    val c = code.uppercase()
    if (c.length != 2 || !c.all { it in 'A'..'Z' }) return "🌐"
    return String(Character.toChars(0x1F1E6 + (c[0] - 'A'))) + String(Character.toChars(0x1F1E6 + (c[1] - 'A')))
}

private fun bytes(n: Long): String = when {
    n >= 1L shl 30 -> "%.2f GB".format(n / (1L shl 30).toDouble())
    n >= 1L shl 20 -> "%.1f MB".format(n / (1L shl 20).toDouble())
    n >= 1L shl 10 -> "%.0f KB".format(n / (1L shl 10).toDouble())
    else -> "$n B"
}

@Composable
internal fun UrnetworkSettingsScreen(onMenuClick: () -> Unit) {
    var page by remember { mutableStateOf(UrPage.MAIN) }
    BackHandler(enabled = page != UrPage.MAIN) { page = UrPage.MAIN }
    val accent = styleTokens()?.gradientEnd ?: UacColors.ConnectingCyan
    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = "URnetwork",
                    subtitle = when (page) {
                        UrPage.MAIN -> homeText("Provider network", "شبکه ارائه‌دهندگان")
                        UrPage.LOCATIONS -> homeText("Exit location", "مکان خروج")
                        UrPage.RESTORE -> homeText("Sign in with a phrase", "ورود با عبارت بازیابی")
                    },
                    icon = Icons.Outlined.Public,
                    accent = accent,
                    onMenuClick = if (page == UrPage.MAIN) onMenuClick else ({ page = UrPage.MAIN }),
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            when (page) {
                UrPage.MAIN -> mainPage(onOpen = { page = it })
                UrPage.LOCATIONS -> locationsPage(onDone = { page = UrPage.MAIN })
                UrPage.RESTORE -> restorePage(onDone = { page = UrPage.MAIN })
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.mainPage(onOpen: (UrPage) -> Unit) {
    item {
        val context = LocalContext.current.applicationContext
        val status by UrnetworkStatusStore.status.collectAsStateWithLifecycle()
        val connection by ConnectionStateStore.state.collectAsStateWithLifecycle()
        val scope = rememberCoroutineScope()
        val connected = status.active && connection != ConnectionState.DISCONNECTED
        var revision by remember { mutableIntStateOf(0) }
        var blocker by remember { mutableStateOf(UrnetworkSettings.blocker(context)) }
        var irDirect by remember { mutableStateOf(UrnetworkSettings.irDirect(context)) }
        var dns by remember { mutableStateOf(UrnetworkSettings.dns(context)) }
        var direct by remember { mutableStateOf(UrnetworkSettings.directList(context)) }
        var block by remember { mutableStateOf(UrnetworkSettings.blockList(context)) }
        var showSeed by remember { mutableStateOf(false) }
        val hasAccount = remember(revision, status.accountName) { UrnetworkCore.hasAccount(context) }
        val seed = remember(revision, showSeed) { UrnetworkCore.seed(context) }
        val code = UrnetworkSettings.locationCode(context)
        val name = UrnetworkSettings.locationName(context)
        val savedText = homeText("Saved", "ذخیره شد")
        val copiedText = homeText("Copied", "کپی شد")

        Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
            if (!UrnetworkCore.supported()) {
                PowCard {
                    Text(
                        homeText("This engine needs a 64-bit (arm64) phone.", "این موتور به گوشی ۶۴ بیتی (arm64) نیاز دارد."),
                        color = UacColors.TextSecondary, fontSize = 13.sp, modifier = Modifier.padding(14.dp),
                    )
                }
            }
            // Live status
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionTitle(homeText("Status", "وضعیت"))
                    Text(
                        when {
                            !status.active -> homeText("Not connected", "متصل نیست")
                            status.added > 0 -> homeText(
                                "Connected through ${status.added} providers", "وصل از طریق ${status.added} ارائه‌دهنده",
                            )
                            else -> homeText("Finding providers…", "در حال یافتن ارائه‌دهنده…")
                        },
                        color = UacColors.TextPrimary, fontSize = 14.sp,
                    )
                    if (status.active) {
                        Text(
                            homeText(
                                "Target ${status.target} · checking ${status.evaluating} · failed ${status.evalFailed} · removed ${status.removed}",
                                "هدف ${status.target} · در حال بررسی ${status.evaluating} · ناموفق ${status.evalFailed} · حذف‌شده ${status.removed}",
                            ),
                            color = UacColors.TextSecondary, fontSize = 12.sp,
                        )
                        if (status.blocker) {
                            Text(
                                homeText("Blocked packets: ${status.blocked}", "بسته‌های مسدودشده: ${status.blocked}"),
                                color = UacColors.TextSecondary, fontSize = 12.sp,
                            )
                        }
                        if (status.insufficient) {
                            Text(
                                homeText("Today's data is used up; nothing passes until the next grant.", "حجم امروز تمام شده؛ تا شارژ بعدی چیزی رد نمی‌شود."),
                                color = UacColors.ErrorRed, fontSize = 13.sp,
                            )
                        }
                        status.error?.let { Text(it, color = UacColors.ErrorRed, fontSize = 12.sp) }
                        status.countries.take(12).forEach { c ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text("${flagOf(c.code)} ${c.name.ifBlank { c.code.uppercase() }}", color = UacColors.TextPrimary, fontSize = 12.sp)
                                Text("${c.count}", color = UacColors.TextSecondary, fontSize = 12.sp)
                            }
                        }
                        status.log.takeLast(6).forEach {
                            Text(it, color = UacColors.TextSecondary, fontSize = 11.sp)
                        }
                    }
                }
            }
            UsageCard(onRestore = { onOpen(UrPage.RESTORE) })
            // Exit location
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionTitle(homeText("Exit location", "مکان خروج"))
                    Row(
                        Modifier.fillMaxWidth().clickable { onOpen(UrPage.LOCATIONS) }.padding(vertical = 6.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(homeText("Country", "کشور"), color = UacColors.TextPrimary, fontSize = 14.sp)
                        Text(
                            if (code == null && name == null) homeText("Best available", "بهترین مکان در دسترس")
                            else "${flagOf(code.orEmpty())} ${name ?: code.orEmpty().uppercase()}",
                            color = UacColors.TextSecondary, fontSize = 14.sp,
                        )
                    }
                    Text(
                        homeText(
                            "While connected, a new location applies without dropping the tunnel.",
                            "اگر وصل باشی، مکان تازه بدون قطع شدن تونل اعمال می‌شود.",
                        ),
                        color = UacColors.TextSecondary, fontSize = 12.sp,
                    )
                }
            }
            // Ads and trackers
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionTitle(homeText("Ads and trackers", "تبلیغات و ردیاب‌ها"))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(homeText("Block ads and trackers", "مسدودسازی تبلیغات و ردیاب‌ها"), color = UacColors.TextPrimary, fontSize = 14.sp, modifier = Modifier.weight(1f))
                        Switch(checked = blocker, onCheckedChange = {
                            blocker = it
                            UrnetworkSettings.setBlocker(context, it)
                            UrnetworkCore.blockerChanged(it)
                        })
                    }
                    Text(
                        homeText(
                            "URnetwork's own list of about 160,000 ad and tracker domains. Off by default; applies without reconnecting. Turn it off if a site misbehaves.",
                            "فهرست خود URnetwork با حدود ۱۶۰ هزار دامنه تبلیغاتی و ردیاب. پیش‌فرض خاموش؛ بدون قطع اتصال اعمال می‌شود. اگر سایتی درست کار نکرد خاموشش کن.",
                        ),
                        color = UacColors.TextSecondary, fontSize = 12.sp,
                    )
                }
            }
            // DNS
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionTitle("DNS")
                    OutlinedTextField(
                        value = dns, onValueChange = { dns = it },
                        singleLine = true, modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("1.1.1.1, 8.8.8.8") },
                    )
                    OutlinedButton(enabled = !connected, onClick = {
                        UrnetworkSettings.setDns(context, dns)
                        Toast.makeText(context, savedText, Toast.LENGTH_SHORT).show()
                    }) { Text(homeText("Save", "ذخیره")) }
                    Text(
                        homeText(
                            "The resolvers the core uses for the few names it looks up itself. Empty = the core's default. Applies from the next connect.",
                            "DNS‌هایی که هسته برای چند نامی که خودش پیدا می‌کند استفاده می‌کند. خالی = پیش‌فرض هسته. از اتصال بعدی اعمال می‌شود.",
                        ),
                        color = UacColors.TextSecondary, fontSize = 12.sp,
                    )
                }
            }
            // Routing
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionTitle(homeText("Routing", "مسیریابی"))
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                        Text(homeText("Iranian sites (.ir) go direct", "سایت‌های ایرانی (.ir) مستقیم"), color = UacColors.TextPrimary, fontSize = 14.sp, modifier = Modifier.weight(1f))
                        Switch(checked = irDirect, onCheckedChange = {
                            irDirect = it
                            UrnetworkSettings.setIrDirect(context, it)
                            if (connected) UrnetworkCore.rulesChanged(context)
                        })
                    }
                    Text(homeText("Direct (outside URnetwork)", "مستقیم (بیرون از URnetwork)"), color = UacColors.TextPrimary, fontSize = 13.sp)
                    OutlinedTextField(
                        value = direct, onValueChange = { direct = it }, modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("example.ir, 1.2.3.0/24") }, minLines = 2,
                    )
                    Text(homeText("Blocked", "مسدود"), color = UacColors.TextPrimary, fontSize = 13.sp)
                    OutlinedTextField(
                        value = block, onValueChange = { block = it }, modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("ads.example.com") }, minLines = 2,
                    )
                    OutlinedButton(onClick = {
                        UrnetworkSettings.setDirectList(context, direct)
                        UrnetworkSettings.setBlockList(context, block)
                        if (connected) UrnetworkCore.rulesChanged(context)
                        Toast.makeText(context, savedText, Toast.LENGTH_SHORT).show()
                    }) { Text(homeText("Save lists", "ذخیره فهرست‌ها")) }
                    Text(
                        homeText(
                            "Names, address ranges or sites, separated by commas. A name includes everything under it. Applies at once while connected.",
                            "نام سایت، آدرس یا بازه با کاما جدا شود. نام شامل زیردامنه‌ها هم می‌شود. هنگام اتصال فوراً اعمال می‌شود.",
                        ),
                        color = UacColors.TextSecondary, fontSize = 12.sp,
                    )
                }
            }
            // Account
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    SectionTitle(homeText("Account", "حساب"))
                    Text(
                        if (hasAccount) {
                            homeText("Ready", "آماده") + (UrnetworkCore.accountName(context)?.let { " · $it" } ?: "")
                        } else homeText("Made automatically on the first connect", "در اولین اتصال خودکار ساخته می‌شود"),
                        color = UacColors.TextSecondary, fontSize = 13.sp,
                    )
                    if (hasAccount) {
                        if (seed != null) {
                            OutlinedButton(onClick = { showSeed = !showSeed }) {
                                Text(if (showSeed) homeText("Hide recovery phrase", "پنهان کردن عبارت بازیابی") else homeText("Show recovery phrase", "نمایش عبارت بازیابی"))
                            }
                            if (showSeed) {
                                Text(seed, color = UacColors.TextPrimary, fontSize = 13.sp)
                                OutlinedButton(onClick = {
                                    context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("URnetwork", seed))
                                    Toast.makeText(context, copiedText, Toast.LENGTH_SHORT).show()
                                }) { Text(homeText("Copy", "کپی")) }
                                Text(
                                    homeText("Keep it safe and give it to nobody; it is the only way back to the account.", "جای امنی نگه دار و به کسی نده؛ تنها راه برگشت حساب است."),
                                    color = UacColors.TextSecondary, fontSize = 12.sp,
                                )
                            }
                        }
                    }
                    OutlinedButton(enabled = !connected, onClick = { onOpen(UrPage.RESTORE) }) {
                        Text(homeText("Sign in with a recovery phrase", "ورود با عبارت بازیابی"))
                    }
                    if (hasAccount) {
                        OutlinedButton(enabled = !connected, onClick = {
                            UrnetworkCore.forgetAccount(context)
                            showSeed = false
                            revision++
                        }) { Text(homeText("New account on next connect", "حساب جدید در اتصال بعدی")) }
                    }
                }
            }
        }
    }
}

@Composable
private fun SectionTitle(text: String) =
    Text(text, color = UacColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)

@Composable
private fun UsageCard(onRestore: () -> Unit) {
    val context = LocalContext.current.applicationContext
    var usage by remember {
        mutableStateOf(UrnetworkSettings.cachedUsage(context)?.let { runCatching { UrnetworkUsage.parse(JSONObject(it), System.currentTimeMillis()) }.getOrNull() })
    }
    var error by remember { mutableStateOf<String?>(null) }
    var signedOut by remember { mutableStateOf(false) }
    var loading by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    val hasAccount = UrnetworkCore.hasAccount(context)

    suspend fun refresh() {
        if (!hasAccount) return
        loading = true
        when (val r = withContext(Dispatchers.IO) { UrnetworkCore.api(context, "balance") }) {
            is UrnetworkCore.Api.Ok -> {
                UrnetworkSettings.saveUsage(context, r.json.toString())
                usage = UrnetworkUsage.parse(r.json, System.currentTimeMillis())
                error = null; signedOut = false
            }
            UrnetworkCore.Api.SignedOut -> signedOut = true
            is UrnetworkCore.Api.Failed -> error = r.reason
        }
        loading = false
    }
    LaunchedEffect(hasAccount) { refresh() }

    PowCard {
        Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            val u = usage
            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween, verticalAlignment = Alignment.CenterVertically) {
                SectionTitle(
                    if (u?.pro == true) homeText("Monthly data", "حجم ماهانه") else homeText("Daily data", "حجم روزانه"),
                )
                OutlinedButton(enabled = !loading && hasAccount, onClick = { scope.launch { refresh() } }) {
                    Text(if (loading) "…" else homeText("Refresh", "به‌روزرسانی"))
                }
            }
            if (u == null) {
                Text(
                    when {
                        !hasAccount -> homeText("Appears after the account is made.", "بعد از ساخته شدن حساب نمایش داده می‌شود.")
                        error != null -> homeText("No figures yet: ", "هنوز اطلاعاتی نیست: ") + error
                        else -> homeText("Getting the account's data…", "در حال گرفتن حجم حساب…")
                    },
                    color = UacColors.TextSecondary, fontSize = 13.sp,
                )
            } else {
                Text(
                    homeText("${bytes(u.used)} of ${bytes(u.total)} used", "${bytes(u.used)} از ${bytes(u.total)} مصرف شده"),
                    color = UacColors.TextPrimary, fontSize = 14.sp,
                )
                LinearProgressIndicator(progress = { u.fraction }, modifier = Modifier.fillMaxWidth())
                Text(
                    homeText("Left: ${bytes(u.remaining)}", "باقی‌مانده: ${bytes(u.remaining)}"),
                    color = if (u.total > 0 && u.remaining <= 0L) UacColors.ErrorRed else UacColors.ConnectedGreen, fontSize = 13.sp,
                )
                u.refreshAt()?.let { at ->
                    val minutes = ((at - System.currentTimeMillis()).coerceAtLeast(0L) + 59_999L) / 60_000L
                    Text(
                        homeText("Next grant in ${minutes / 60} h ${minutes % 60} min", "شارژ بعدی تا ${minutes / 60} ساعت و ${minutes % 60} دقیقه دیگر"),
                        color = UacColors.TextSecondary, fontSize = 12.sp,
                    )
                }
                if (u.pending > 0) {
                    Text(homeText("Settling: ${bytes(u.pending)}", "در حال تسویه: ${bytes(u.pending)}"), color = UacColors.TextSecondary, fontSize = 12.sp)
                }
            }
            error?.takeIf { u != null }?.let { Text(it, color = UacColors.ErrorRed, fontSize = 12.sp) }
            if (signedOut) {
                Text(
                    homeText("URnetwork no longer accepts this account's sign-in. Sign in again with the recovery phrase.", "URnetwork ورود این حساب را نمی‌پذیرد. با عبارت بازیابی دوباره وارد شو."),
                    color = UacColors.ErrorRed, fontSize = 13.sp,
                )
                OutlinedButton(onClick = onRestore) { Text(homeText("Sign in", "ورود")) }
            }
        }
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.locationsPage(onDone: () -> Unit) {
    item {
        val context = LocalContext.current.applicationContext
        var list by remember {
            mutableStateOf(UrnetworkSettings.cachedLocations(context)?.let { runCatching { parseLocations(JSONObject(it)) }.getOrNull() })
        }
        var loading by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }
        var query by remember { mutableStateOf("") }
        var selected by remember { mutableStateOf(UrnetworkSettings.locationCode(context)) }

        LaunchedEffect(Unit) {
            loading = true
            when (val r = withContext(Dispatchers.IO) { UrnetworkCore.api(context, "locations") }) {
                is UrnetworkCore.Api.Ok -> {
                    UrnetworkSettings.saveLocations(context, r.json.toString())
                    list = parseLocations(r.json); error = null
                }
                UrnetworkCore.Api.SignedOut -> error = UrnetworkCore.readable("auth")
                is UrnetworkCore.Api.Failed -> error = r.reason
            }
            loading = false
        }

        fun choose(loc: UrLocation?) {
            if (loc == null) UrnetworkSettings.setBest(context)
            else {
                val json = JSONObject()
                    .put("connect_location_id", JSONObject().put("location_id", loc.id))
                    .put("name", loc.name)
                    .put("location_type", "country")
                    .put("country_code", loc.code)
                    .put("country_location_id", loc.id)
                    .put("provider_count", loc.providers)
                UrnetworkSettings.setLocation(context, json.toString(), loc.name, loc.code)
            }
            selected = loc?.code
            UrnetworkCore.locationChanged(context)
            onDone()
        }

        Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = query, onValueChange = { query = it }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text(homeText("Search countries", "جستجوی کشور")) },
                    )
                    LocationRow("🌐", homeText("Best available", "بهترین مکان در دسترس"), homeText("Recommended: the most responsive providers anywhere", "پیشنهادی: پاسخ‌گوترین ارائه‌دهنده‌ها از هر کشور"), selected == null) { choose(null) }
                }
            }
            PowCard {
                Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    val all = list
                    when {
                        all == null && loading -> Text(homeText("Getting the country list from URnetwork…", "در حال گرفتن فهرست کشورها از URnetwork…"), color = UacColors.TextSecondary, fontSize = 13.sp)
                        all == null -> Text(homeText("The country list did not come: ", "فهرست کشورها گرفته نشد: ") + (error ?: ""), color = UacColors.ErrorRed, fontSize = 13.sp)
                        else -> {
                            val q = query.trim().lowercase()
                            val locale = java.util.Locale.getDefault()
                            all.filter { l ->
                                q.isEmpty() || l.name.lowercase().contains(q) || l.code == q ||
                                    java.util.Locale("", l.code.uppercase()).getDisplayCountry(locale).lowercase().contains(q)
                            }.forEach { l ->
                                val local = java.util.Locale("", l.code.uppercase()).getDisplayCountry(locale).ifBlank { l.name }
                                LocationRow(flagOf(l.code), local, homeText("${l.providers} providers", "${l.providers} ارائه‌دهنده"), selected.equals(l.code, ignoreCase = true)) { choose(l) }
                            }
                            error?.let { Text(homeText("No fresh list; showing the last one: ", "فهرست تازه نیامد؛ آخرین فهرست: ") + it, color = UacColors.ErrorRed, fontSize = 12.sp) }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LocationRow(flag: String, title: String, detail: String, selected: Boolean, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clickable(onClick = onClick).padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(flag, fontSize = 20.sp)
        Column(Modifier.weight(1f)) {
            Text(title, color = UacColors.TextPrimary, fontSize = 14.sp)
            Text(detail, color = UacColors.TextSecondary, fontSize = 11.sp)
        }
        if (selected) Text("✓", color = UacColors.ConnectedGreen, fontSize = 16.sp)
    }
}

private fun androidx.compose.foundation.lazy.LazyListScope.restorePage(onDone: () -> Unit) {
    item {
        val context = LocalContext.current.applicationContext
        val connection by ConnectionStateStore.state.collectAsStateWithLifecycle()
        val scope = rememberCoroutineScope()
        var phrase by remember { mutableStateOf("") }
        var busy by remember { mutableStateOf(false) }
        var error by remember { mutableStateOf<String?>(null) }
        val connected = connection != ConnectionState.DISCONNECTED
        PowCard {
            Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    value = phrase, onValueChange = { phrase = it; error = null }, modifier = Modifier.fillMaxWidth(), minLines = 4,
                    placeholder = { Text(homeText("The account's recovery phrase (English words, space separated)", "عبارت بازیابی حساب (کلمه‌های انگلیسی با فاصله)")) },
                )
                Text(
                    if (connected) homeText("Disconnect first; the account does not change under a live connection.", "اول قطع کن؛ حساب روی اتصال روشن عوض نمی‌شود.")
                    else homeText("This phone's current account is set aside. Copy its phrase first if you still need it.", "حساب فعلی کنار گذاشته می‌شود. اگر لازمش داری اول عبارتش را کپی کن."),
                    color = UacColors.TextSecondary, fontSize = 12.sp,
                )
                OutlinedButton(
                    enabled = !busy && !connected && phrase.trim().split(Regex("\\s+")).size >= 6,
                    onClick = {
                        busy = true
                        scope.launch {
                            val err = withContext(Dispatchers.IO) { UrnetworkCore.restoreAccount(context, phrase) }
                            busy = false
                            if (err == null) {
                                Toast.makeText(context, "OK", Toast.LENGTH_SHORT).show()
                                delay(100)
                                onDone()
                            } else error = err
                        }
                    },
                ) { Text(if (busy) "…" else homeText("Sign in", "ورود")) }
                error?.let { Text(it, color = UacColors.ErrorRed, fontSize = 13.sp) }
            }
        }
    }
}
