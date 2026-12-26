package com.uacspoofer.mobile.ui

import android.content.ClipboardManager
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.ContentPaste
import androidx.compose.material.icons.outlined.ErrorOutline
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.compositeOver
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.uacspoofer.mobile.engine.pow.PowEngineSettings
import com.uacspoofer.mobile.engine.pow.PowOpener
import com.uacspoofer.mobile.engine.pow.PowOpenerEntry
import com.uacspoofer.mobile.engine.pow.PowOpenerFault
import com.uacspoofer.mobile.engine.pow.PowOpenerLibrary
import com.uacspoofer.mobile.ui.theme.UacColors

@Composable
internal fun PowOpenerRow(settings: PowEngineSettings, change: PowChange, accent: Color) {
    val context = LocalContext.current
    val library = remember(context) { PowOpenerLibrary.get(context) }
    val entries by library.entries.collectAsStateWithLifecycle()
    var listed by rememberSaveable { mutableStateOf(false) }
    var adding by rememberSaveable { mutableStateOf(false) }

    val chosen = settings.customOpener
    val shown = if (chosen.isNotEmpty() && entries.none { it.recipe == chosen }) {
        entries + PowOpenerEntry(homeText("Current pattern", "الگوی فعلی"), chosen)
    } else entries

    PowPickerHead(
        icon = Icons.Outlined.Shield,
        label = homeText("Connection disguise", "استتار اتصال"),
        subtitle = homeText("For strict networks", "برای شبکه‌هایی با فیلترینگ شدید"),
        value = shown.firstOrNull { it.recipe == chosen }?.let { shortName(it.name) } ?: homeText("Default", "پیش‌فرض"),
        accent = accent,
        valueModifier = Modifier.widthIn(max = 140.dp),
        onClick = { listed = true },
    )

    if (listed) {
        PowOpenerSheet(
            entries = shown,
            chosen = chosen,
            full = entries.size >= PowOpenerLibrary.MAX_ENTRIES,
            accent = accent,
            onSelect = { recipe -> change { it.copy(customOpener = recipe) } },
            onDelete = { recipe ->
                library.remove(recipe)
                if (recipe == chosen) change { it.copy(customOpener = "") }
            },
            onAdd = { adding = true },
            onDismiss = { listed = false },
        )
    }

    if (adding) {
        PowOpenerDialog(
            accent = accent,
            onDismiss = { adding = false },
            onSave = { entry ->
                // A new pattern is chosen at once.
                library.put(entry)?.let { saved -> change { it.copy(customOpener = saved.recipe) } }
                adding = false
            },
        )
    }
}

private fun shortName(name: String): String =
    if (name.length <= SHORT_NAME) name else homeLtr(name.take(SHORT_NAME - 2).trimEnd() + "…")

private const val SHORT_NAME = 15

@Composable
internal fun PowOpenerDialog(accent: Color, onDismiss: () -> Unit, onSave: (PowOpenerEntry) -> Unit) {
    val context = LocalContext.current
    var name by rememberSaveable { mutableStateOf("") }
    var recipe by rememberSaveable { mutableStateOf("") }
    val fault = remember(recipe) { PowOpener.fault(recipe) }

    fun take(text: String) {
        val read = PowOpener.read(text)
        recipe = read.recipe
        if (name.isBlank() && read.name.isNotEmpty()) name = read.name
    }

    Dialog(onDismissRequest = onDismiss, properties = DialogProperties(dismissOnClickOutside = recipe.isBlank())) {
        PowDirectional {
            Surface(shape = RoundedCornerShape(20.dp), color = PowSheetColor.compositeOver(UacColors.BackgroundMiddle)) {
                Column(
                    Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(18.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(PowGap)) {
                        PowIconTile(Icons.Outlined.Add, accent)
                        Text(
                            homeText("Add pattern", "افزودن الگو"),
                            Modifier.weight(1f).semantics { heading() },
                            color = UacColors.TextPrimary,
                            fontSize = 16.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                    }
                    OutlinedTextField(
                        value = name,
                        onValueChange = { name = it.take(PowOpener.MAX_NAME) },
                        modifier = Modifier.fillMaxWidth(),
                        singleLine = true,
                        shape = PowShape,
                        label = { Text(homeText("Name", "نام")) },
                        colors = openerFieldColors(accent),
                    )
                    OutlinedTextField(
                        value = recipe,
                        onValueChange = { text ->
                            // Many characters at once is a paste.
                            if (text.length > recipe.length + 12 && text.contains('\n')) take(text)
                            else recipe = text.take(PowOpener.MAX_TEXT)
                        },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 132.dp, max = 240.dp),
                        shape = PowShape,
                        label = { Text(homeText("Pattern text", "متن الگو")) },
                        textStyle = recipeStyle(),
                        isError = recipe.isNotBlank() && fault != null,
                        colors = openerFieldColors(accent),
                    )
                    if (recipe.isNotBlank()) OpenerCheck(fault)
                    OpenerPaste(accent) {
                        context.getSystemService(ClipboardManager::class.java)
                            ?.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString()
                            ?.takeIf { it.isNotBlank() }?.let(::take)
                    }
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        PowButton(
                            text = homeText("Cancel", "انصراف"),
                            enabled = true,
                            accent = UacColors.TextSecondary,
                            filled = false,
                            modifier = Modifier.weight(1f),
                            onClick = onDismiss,
                        )
                        PowButton(
                            text = homeText("Save", "ذخیره"),
                            enabled = fault == null,
                            accent = accent,
                            filled = true,
                            modifier = Modifier.weight(1f),
                            onClick = { onSave(PowOpenerEntry(name, recipe)) },
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun OpenerPaste(accent: Color, onClick: () -> Unit) {
    Row(
        Modifier.clip(PowShape).clickable(role = Role.Button, onClick = onClick).heightIn(min = 40.dp).padding(horizontal = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Icon(Icons.Outlined.ContentPaste, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
        Text(
            homeText("Paste from clipboard", "چسباندن از کلیپ‌بورد"),
            color = accent,
            fontSize = 13.sp,
            fontWeight = FontWeight.SemiBold,
        )
    }
}

@Composable
private fun OpenerCheck(fault: PowOpenerFault?) {
    val good = fault == null
    val tint = if (good) UacColors.ConnectedGreen else UacColors.ErrorRed
    val line = fault?.line ?: 0
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Icon(
            if (good) Icons.Outlined.CheckCircle else Icons.Outlined.ErrorOutline,
            contentDescription = null,
            tint = tint,
            modifier = Modifier.size(16.dp),
        )
        Text(
            homeLatinDigits(
                when {
                    good -> homeText("The pattern is valid.", "الگو معتبر است.")
                    line == 0 -> homeText("The pattern is not valid.", "الگو معتبر نیست.")
                    else -> homeText("Line $line is not valid.", "خط ${homeLtr(line.toString())} معتبر نیست.")
                },
            ),
            color = tint,
            fontSize = PowHintSize,
            lineHeight = PowHintLine,
        )
    }
}

@Composable
private fun recipeStyle() = LocalTextStyle.current.copy(
    fontFamily = FontFamily.Monospace,
    fontSize = 13.sp,
    lineHeight = 20.sp,
    textDirection = TextDirection.Ltr,
    textAlign = TextAlign.Left,
)

@Composable
internal fun openerFieldColors(accent: Color) = OutlinedTextFieldDefaults.colors(
    focusedBorderColor = accent,
    unfocusedBorderColor = Color.White.copy(alpha = 0.16f),
    focusedLabelColor = accent,
    cursorColor = accent,
    focusedTextColor = UacColors.TextPrimary,
    unfocusedTextColor = UacColors.TextPrimary,
)
