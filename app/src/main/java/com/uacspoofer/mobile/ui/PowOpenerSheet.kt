package com.uacspoofer.mobile.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.CheckCircle
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.RadioButtonUnchecked
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.withFrameNanos
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.mobile.engine.pow.PowOpenerEntry
import com.uacspoofer.mobile.engine.pow.PowOpenerLibrary
import com.uacspoofer.mobile.ui.theme.UacColors
import kotlinx.coroutines.launch

private const val SEARCH_ABOVE = 7

private const val SHEET_PART = 0.82f

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun PowOpenerSheet(
    entries: List<PowOpenerEntry>,
    chosen: String,
    full: Boolean,
    accent: Color,
    onSelect: (String) -> Unit,
    onDelete: (String) -> Unit,
    onAdd: () -> Unit,
    onDismiss: () -> Unit,
) {
    val sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val scope = rememberCoroutineScope()
    ModalBottomSheet(
        onDismissRequest = onDismiss,
        sheetState = sheetState,
        containerColor = PowSheetColor,
        contentColor = Color.White,
        dragHandle = { PowSheetHandle() },
    ) {
        PowDirectional {
            PowOpenerList(
                entries, chosen, full, accent,
                onSelect = {
                    onSelect(it)
                    scope.launch { sheetState.hide() }.invokeOnCompletion { if (!sheetState.isVisible) onDismiss() }
                },
                onDelete = onDelete,
                onAdd = onAdd,
                modifier = Modifier.heightIn(max = (LocalConfiguration.current.screenHeightDp * SHEET_PART).dp),
            )
        }
    }
}

@Composable
internal fun PowOpenerList(
    entries: List<PowOpenerEntry>,
    chosen: String,
    full: Boolean,
    accent: Color,
    onSelect: (String) -> Unit,
    onDelete: (String) -> Unit,
    onAdd: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var doubted by rememberSaveable { mutableStateOf<String?>(null) }
    val searching = query.isNotBlank() && entries.size > SEARCH_ABOVE
    val found = remember(entries, query, searching) { if (searching) entries.filter { openerMatches(it, query) } else entries }
    val place = entries.indexOfFirst { it.recipe == chosen } + 1
    val list = rememberLazyListState(initialFirstVisibleItemIndex = (place - 1).coerceAtLeast(0))

    LaunchedEffect(chosen) {
        if (found.none { it.recipe == chosen }) query = ""
        withFrameNanos {}
        withFrameNanos {}
        val rows = list.layoutInfo
        val seen = rows.visibleItemsInfo.any { it.index == place && it.offset >= 0 && it.offset + it.size <= rows.viewportEndOffset }
        if (query.isBlank() && !seen) list.animateScrollToItem((place - 1).coerceAtLeast(0))
    }

    Column(
        modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, top = 2.dp, bottom = 20.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(Modifier.padding(horizontal = 4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(
                homeText("Connection disguise", "استتار اتصال"),
                Modifier.padding(top = 4.dp).semantics { heading() },
                color = UacColors.TextPrimary,
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
            )
            PowHint(
                homeText(
                    "If it does not connect, choose another pattern. Applies from the next connection.",
                    "اگر اتصال برقرار نشد، الگوی دیگری را انتخاب کنید. از اتصال بعدی اعمال می‌شود.",
                ),
            )
        }
        if (entries.size > SEARCH_ABOVE) OpenerSearch(query, accent) {
            query = it
            list.requestScrollToItem(0)
        }
        LazyColumn(
            state = list,
            modifier = Modifier.fillMaxWidth().weight(1f, fill = false),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            if (!searching) item(key = "") {
                OpenerRow(
                    title = homeText("Default", "پیش‌فرض"),
                    selected = chosen.isEmpty(),
                    accent = accent,
                    onSelect = { onSelect("") },
                )
            }
            items(found, key = { it.recipe }) { entry ->
                OpenerRow(
                    title = entry.name,
                    selected = entry.recipe == chosen,
                    accent = accent,
                    onSelect = { onSelect(entry.recipe) },
                    doubted = doubted == entry.recipe,
                    onDoubt = { doubted = if (it) entry.recipe else null },
                    onDelete = { onDelete(entry.recipe) },
                )
            }
            if (found.isEmpty() && searching) item(key = "note") {
                Box(Modifier.padding(horizontal = 4.dp, vertical = 14.dp)) {
                    PowHint(homeText("No pattern has this name.", "الگویی با این نام پیدا نشد."))
                }
            }
        }
        if (full) Box(Modifier.padding(horizontal = 4.dp)) {
            PowHint(
                homeText(
                    "The list is full (${PowOpenerLibrary.MAX_ENTRIES} patterns). Delete one to add another.",
                    "فهرست پر است (${homeLtr(PowOpenerLibrary.MAX_ENTRIES.toString())} الگو). برای افزودن، یکی را حذف کنید.",
                ),
            )
        } else AddOpener(accent, onAdd)
    }
}

internal fun openerMatches(entry: PowOpenerEntry, query: String): Boolean {
    val name = plain(entry.name)
    return plain(query).split(' ').all { it in name }
}

private fun plain(text: String): String =
    text.trim().lowercase().replace('ي', 'ی').replace('ك', 'ک').replace("\u200C", "")

@Composable
private fun AddOpener(accent: Color, onClick: () -> Unit) {
    Row(
        Modifier.fillMaxWidth().clip(PowShape).clickable(role = Role.Button, onClick = onClick).heightIn(min = 44.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
    ) {
        Icon(Icons.Outlined.Add, contentDescription = null, tint = accent, modifier = Modifier.size(18.dp))
        Text(homeText("Add pattern", "افزودن الگو"), color = accent, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
    }
}

@Composable
private fun OpenerSearch(query: String, accent: Color, onChange: (String) -> Unit) {
    val focus = remember { FocusRequester() }
    OutlinedTextField(
        value = query,
        onValueChange = onChange,
        modifier = Modifier.fillMaxWidth().focusRequester(focus),
        singleLine = true,
        shape = PowShape,
        placeholder = {
            Text(homeText("Search by name", "جست‌وجوی نام"), color = UacColors.TextSecondary, fontSize = 13.sp)
        },
        leadingIcon = {
            Icon(Icons.Outlined.Search, contentDescription = null, tint = UacColors.TextSecondary, modifier = Modifier.size(20.dp))
        },
        trailingIcon = if (query.isEmpty()) null else {
            {
                val clear = homeText("Clear search", "پاک کردن جست‌وجو")
                Box(
                    Modifier.size(44.dp).clip(CircleShape).clickable(role = Role.Button) {
                        onChange("")
                        focus.requestFocus()
                    },
                    contentAlignment = Alignment.Center,
                ) {
                    Icon(Icons.Outlined.Close, contentDescription = clear, tint = UacColors.TextSecondary, modifier = Modifier.size(18.dp))
                }
            }
        },
        colors = openerFieldColors(accent),
    )
}

@Composable
private fun OpenerRow(
    title: String,
    selected: Boolean,
    accent: Color,
    onSelect: () -> Unit,
    doubted: Boolean = false,
    onDoubt: (Boolean) -> Unit = {},
    onDelete: (() -> Unit)? = null,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(PowShape)
            .background(if (selected) accent.copy(alpha = 0.12f) else Color.White.copy(alpha = 0.03f))
            .border(1.dp, if (selected) accent.copy(alpha = 0.55f) else PowBorder, PowShape)
            .selectable(selected = selected, role = Role.RadioButton, onClick = onSelect)
            .heightIn(min = 48.dp)
            .padding(start = PowPad, end = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(PowGap),
    ) {
        Icon(
            if (selected) Icons.Outlined.CheckCircle else Icons.Outlined.RadioButtonUnchecked,
            contentDescription = null,
            tint = if (selected) accent else UacColors.TextSecondary.copy(alpha = 0.7f),
            modifier = Modifier.size(20.dp),
        )
        Text(
            homeLatinDigits(title),
            Modifier.weight(1f).padding(vertical = 8.dp),
            color = if (selected) accent else UacColors.TextPrimary,
            fontSize = 14.sp,
            lineHeight = 20.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            style = LocalTextStyle.current.copy(textDirection = TextDirection.Content),
            textAlign = if (LocalHomePersian.current) TextAlign.Right else TextAlign.Left,
        )
        if (onDelete != null) {
            if (doubted) Row {
                RowAction(homeText("Delete", "حذف"), UacColors.ErrorRed, onDelete)
                RowAction(homeText("Cancel", "انصراف"), UacColors.TextSecondary) { onDoubt(false) }
            } else Box(
                Modifier.size(44.dp).clip(CircleShape).clickable(role = Role.Button) { onDoubt(true) },
                contentAlignment = Alignment.Center,
            ) {
                Icon(
                    Icons.Outlined.DeleteOutline,
                    contentDescription = homeText("Delete $title", "حذف $title"),
                    tint = UacColors.TextSecondary,
                    modifier = Modifier.size(18.dp),
                )
            }
        }
    }
}

@Composable
private fun RowAction(text: String, tint: Color, onClick: () -> Unit) {
    Box(
        Modifier.clip(PowShape).clickable(role = Role.Button, onClick = onClick).heightIn(min = 44.dp).padding(horizontal = 10.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(text, color = tint, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
    }
}
