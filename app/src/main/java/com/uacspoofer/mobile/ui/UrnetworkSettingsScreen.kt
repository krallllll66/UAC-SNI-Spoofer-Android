// URnetwork settings: account (made automatically on first connect) and live provider list.
package com.uacspoofer.mobile.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Public
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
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
import com.uacspoofer.mobile.engine.urnetwork.UrnetworkStatusStore
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens
import java.io.File

@Composable
internal fun UrnetworkSettingsScreen(onMenuClick: () -> Unit) {
    val context = LocalContext.current.applicationContext
    val status by UrnetworkStatusStore.status.collectAsStateWithLifecycle()
    val connection by ConnectionStateStore.state.collectAsStateWithLifecycle()
    val accent = styleTokens()?.gradientEnd ?: UacColors.ConnectingCyan
    var revision by remember { mutableStateOf(0) }
    var showSeed by remember { mutableStateOf(false) }
    val hasAccount = remember(revision, status.accountName) { UrnetworkCore.hasAccount(context) }
    val busy = connection != ConnectionState.DISCONNECTED

    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = "URnetwork",
                    subtitle = homeText("Provider network", "شبکه ارائه‌دهندگان"),
                    icon = Icons.Outlined.Public,
                    accent = accent,
                    onMenuClick = onMenuClick,
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            item {
                PowCard {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Text(homeText("Account", "حساب"), color = UacColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            if (hasAccount) {
                                homeText("Ready", "آماده") + (UrnetworkCore.accountName(context)?.let { " · $it" } ?: "")
                            } else {
                                homeText("Made automatically on the first connect", "در اولین اتصال خودکار ساخته می‌شود")
                            },
                            color = UacColors.TextSecondary,
                            fontSize = 13.sp,
                        )
                        if (hasAccount) {
                            val seed = UrnetworkCore.seed(context)
                            if (seed != null) {
                                OutlinedButton(onClick = { showSeed = !showSeed }) {
                                    Text(homeText(if (showSeed) "Hide recovery phrase" else "Show recovery phrase", if (showSeed) "پنهان کردن عبارت بازیابی" else "نمایش عبارت بازیابی"))
                                }
                                if (showSeed) {
                                    Text(seed, color = UacColors.TextPrimary, fontSize = 12.sp)
                                }
                            }
                            OutlinedButton(
                                enabled = !busy,
                                onClick = {
                                    runCatching { File(context.filesDir, "urnetwork").deleteRecursively() }
                                    UrnetworkStatusStore.account(null)
                                    showSeed = false
                                    revision++
                                },
                            ) { Text(homeText("New account on next connect", "حساب جدید در اتصال بعدی")) }
                        }
                    }
                }
            }
            item {
                PowCard {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text(homeText("Providers", "ارائه‌دهنده‌ها"), color = UacColors.TextPrimary, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                        Text(
                            if (status.active && status.added > 0) {
                                homeText("Connected through ${status.added} providers", "وصل از طریق ${status.added} ارائه‌دهنده")
                            } else {
                                homeText("Not connected", "متصل نیست")
                            },
                            color = UacColors.TextSecondary,
                            fontSize = 13.sp,
                        )
                        status.countries.take(30).forEach { c ->
                            Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                                Text(c.name.ifBlank { c.code }, color = UacColors.TextPrimary, fontSize = 13.sp)
                                Text("${c.count}", color = UacColors.TextSecondary, fontSize = 13.sp)
                            }
                        }
                    }
                }
            }
            item {
                if (!UrnetworkCore.supported()) {
                    Text(
                        homeText("This engine needs a 64-bit (arm64) phone.", "این موتور به گوشی ۶۴ بیتی (arm64) نیاز دارد."),
                        color = UacColors.TextSecondary,
                        fontSize = 13.sp,
                        modifier = Modifier.padding(4.dp),
                    )
                }
            }
        }
    }
}
