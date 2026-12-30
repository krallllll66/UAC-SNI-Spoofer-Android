// Amnezia method page: own config (paste), what it does, and this method's own log.
package com.uacspoofer.mobile.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.foundation.border
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.method.AmneziaConfigs
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.ui.theme.UacColors
import com.uacspoofer.mobile.ui.theme.styleTokens

@Composable
internal fun AmneziaSettingsScreen(onMenuClick: () -> Unit) {
    val accent = styleTokens()?.gradientEnd ?: UacColors.ConnectingCyan
    PowDirectional {
        ToolPageScaffold(
            accent = accent,
            textStyle = homeLocalizedTextStyle().copy(textAlign = TextAlign.Start),
            header = {
                ToolPageHeader(
                    title = "Amnezia",
                    subtitle = homeText("AmneziaWG and WireGuard", "امنزیا و وایرگارد"),
                    icon = Icons.Outlined.Shield,
                    accent = accent,
                    onMenuClick = onMenuClick,
                    navigationDescription = homeText("Open menu", "باز کردن منو"),
                )
            },
        ) {
            item { ConfigCard() }
            item { LogCard() }
        }
    }
}

@Composable
private fun ConfigCard() {
    val context = LocalContext.current.applicationContext
    var text by remember { mutableStateOf(AmneziaConfigs.userConfig(context)) }
    var saved by remember { mutableStateOf(false) }
    Column(
        Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Text(homeText("Your own config", "کانفیگ شخصی"), fontSize = 15.sp, color = UacColors.TextPrimary)
        Text(
            homeText(
                "Leave empty to use the free public servers. Paste an AmneziaWG/WireGuard .conf or a wireguard:// link to use your own.",
                "خالی بگذارید تا از سرورهای رایگان داخل برنامه استفاده شود. برای کانفیگ خودتان، فایل .conf امنزیا/وایرگارد یا لینک wireguard:// را بچسبانید.",
            ),
            fontSize = 12.sp,
            color = UacColors.TextSecondary,
        )
        OutlinedTextField(
            value = text,
            onValueChange = { text = it; saved = false },
            modifier = Modifier.fillMaxWidth(),
            minLines = 4,
            maxLines = 8,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            OutlinedButton(onClick = {
                val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                cm.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.let { text = it; saved = false }
            }) { Text(homeText("Paste", "چسباندن")) }
            OutlinedButton(onClick = { AmneziaConfigs.saveUserConfig(context, text); saved = true }) {
                Text(if (saved) homeText("Saved", "ذخیره شد") else homeText("Save", "ذخیره"))
            }
            OutlinedButton(onClick = { text = ""; AmneziaConfigs.saveUserConfig(context, ""); saved = true }) {
                Text(homeText("Use free servers", "سرورهای رایگان"))
            }
        }
    }
}

@Composable
private fun LogCard() {
    var open by remember { mutableStateOf(false) }
    val entries by AppLogRepository.entries.collectAsStateWithLifecycle()
    val mine = entries.filter { it.source == LogSource.METHOD && it.message.startsWith("[amnezia]") }.takeLast(200).reversed()
    Column(
        Modifier.fillMaxWidth().background(ToolCardBrush, ToolCardShape).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Text(homeText("Amnezia log", "لاگ امنزیا"), fontSize = 15.sp, color = UacColors.TextPrimary)
            OutlinedButton(onClick = { open = !open }) { Text(if (open) homeText("Hide", "بستن") else homeText("Show", "نمایش")) }
        }
        if (open) {
            if (mine.isEmpty()) {
                Text(homeText("Nothing yet", "هنوز چیزی ثبت نشده"), fontSize = 12.sp, color = UacColors.TextSecondary)
            }
            mine.forEach {
                Text("${it.timestamp}  ${it.message.removePrefix("[amnezia] ")}", fontSize = 11.sp, color = UacColors.TextSecondary)
            }
        }
    }
}
