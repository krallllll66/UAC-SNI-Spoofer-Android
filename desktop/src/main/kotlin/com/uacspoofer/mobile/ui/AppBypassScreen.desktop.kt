package com.uacspoofer.mobile.ui

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalTextStyle
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.RadioButton
import androidx.compose.material3.RadioButtonDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.rememberTextMeasurer
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextDirection
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.uacspoofer.desktop.apps.BypassNote
import com.uacspoofer.desktop.apps.Program
import com.uacspoofer.desktop.apps.ProgramBypass
import com.uacspoofer.desktop.apps.ProgramBypassView
import com.uacspoofer.desktop.apps.ProgramIcons
import com.uacspoofer.desktop.apps.Programs
import com.uacspoofer.desktop.net.tunnel.SplitMode
import com.uacspoofer.desktop.ui.FileDialogs
import com.uacspoofer.mobile.logging.AppLogRepository
import com.uacspoofer.mobile.logging.LogSource
import com.uacspoofer.mobile.ui.theme.UacColors
import java.io.File
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.withContext

private fun bypassLtr(value: String): String = "\u2066$value\u2069"

private data class RoutingModeUi(
    val mode: SplitMode,
    val english: String,
    val persian: String,
)

private val RoutingModes = listOf(
    RoutingModeUi(
        SplitMode.ALL,
        "All apps use the VPN",
        "همه برنامه‌ها از ${bypassLtr("VPN")} استفاده کنند",
    ),
    RoutingModeUi(
        SplitMode.EXCEPT,
        "Selected apps do not use the VPN",
        "برنامه‌های انتخابی از ${bypassLtr("VPN")} استفاده نکنند",
    ),
    RoutingModeUi(
        SplitMode.ONLY,
        "Only selected apps use the VPN",
        "فقط برنامه‌های انتخابی از ${bypassLtr("VPN")} استفاده کنند",
    ),
)

private data class ListedProgram(val program: Program, val gone: Boolean = false) {
    val key = Programs.key(program.path)
}

private suspend fun <T> orNull(what: String, work: suspend () -> T): T? =
    try {
        work()
    } catch (closed: CancellationException) {
        throw closed
    } catch (error: Throwable) {
        AppLogRepository.warning(LogSource.APP, "App Bypass: $what failed", error)
        null
    }

private const val ICONS_AT_ONCE = 4

private val ListRoom = 190.dp

@Composable
internal fun AppBypassScreen(onMenuClick: () -> Unit) = ProgramBypassScreen(onMenuClick)

@Composable
internal fun ProgramBypassScreen(
    onMenuClick: () -> Unit,
    view: ProgramBypassView = ProgramBypass.view,
    onMode: (SplitMode) -> Unit = { ProgramBypass.onMode(it) },
    onSelect: (path: String, selected: Boolean) -> Unit = { path, selected -> ProgramBypass.onSelect(path, selected) },
    listPrograms: () -> List<Program> = Programs::list,
    describe: (path: String) -> Program = Programs::of,
    exists: (path: String) -> Boolean = { File(it).isFile },
    loadIcon: (path: String) -> ImageBitmap? = ProgramIcons::load,
    pickProgram: suspend () -> File? = FileDialogs::openProgram,
) {
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current
    val isPersian = LocalHomePersian.current
    val baseTextStyle = LocalTextStyle.current
    val localizedTextStyle = homeLocalizedFont()?.let { baseTextStyle.copy(fontFamily = it) } ?: baseTextStyle
    var installed by remember { mutableStateOf<List<ListedProgram>?>(null) }
    var others by remember { mutableStateOf<Map<String, ListedProgram>?>(null) }
    var query by remember { mutableStateOf("") }
    var searchFocused by remember { mutableStateOf(false) }
    var picking by remember { mutableStateOf(false) }
    var added by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    val iconTurns = remember { Semaphore(ICONS_AT_ONCE) }
    val appListState = rememberLazyListState()
    val listStartFocus = remember { FocusRequester() }
    val searchMode = searchFocused || query.isNotBlank()
    val selected = remember(view.selected) { view.selected.mapTo(HashSet(), Programs::key) }

    LaunchedEffect(Unit) {
        val programs = withContext(Dispatchers.IO) { orNull("reading the programs") { listPrograms() } }
        installed = programs.orEmpty().map { ListedProgram(it) }.distinctBy { it.key }
    }

    LaunchedEffect(installed, view.selected) {
        val known = installed?.mapTo(HashSet()) { it.key } ?: return@LaunchedEffect
        val unknown = view.selected.filter { path -> Programs.key(path).let { it !in known && it !in others.orEmpty() } }
        val found = withContext(Dispatchers.IO) {
            unknown.map { path ->
                val name = orNull("describing a program") { describe(path).name } ?: File(path).nameWithoutExtension
                ListedProgram(Program(name, path), gone = !exists(path))
            }
        }
        // Of several versions, the one that is there.
        others = others.orEmpty() + found.sortedBy { it.gone }.distinctBy { it.key }.associateBy { it.key }
    }

    val apps = remember(installed, others) {
        val listed = installed
        val more = others
        if (listed == null || more == null) null else (listed + more.values).distinctBy { it.key }
    }

    val filteredApps = remember(apps, query, selected) {
        val needle = query.trim().lowercase()
        apps.orEmpty()
            .mapNotNull { app ->
                val label = app.program.name.lowercase()
                val fileName = app.key.substringAfterLast('\\')
                val score = when {
                    needle.isBlank() -> 0
                    label == needle -> 0
                    label.startsWith(needle) -> 1
                    label.split(' ', '-', '_').any { it.startsWith(needle) } -> 2
                    label.contains(needle) -> 3
                    fileName.startsWith(needle) -> 4
                    fileName.removeSuffix(".exe").contains(needle) -> 5
                    else -> Int.MAX_VALUE
                }
                if (score == Int.MAX_VALUE) null else app to score
            }
            .sortedWith(
                compareBy<Pair<ListedProgram, Int>> { it.second }
                    .thenByDescending { it.first.key in selected }
                    .thenBy { it.first.program.name.lowercase() }
                    .thenBy { it.first.key },
            )
            .map(Pair<ListedProgram, Int>::first)
    }

    LaunchedEffect(query) {
        if (query.isNotBlank() && filteredApps.isNotEmpty()) appListState.scrollToItem(0)
    }

    LaunchedEffect(added, filteredApps) {
        val index = filteredApps.indexOfFirst { it.key == added }
        if (index < 0) return@LaunchedEffect
        appListState.scrollToItem(index)
        added = null
    }

    fun addProgram() {
        if (picking) return
        picking = true
        scope.launch {
            try {
                val program = orNull("picking a program") {
                    pickProgram()?.let { file -> withContext(Dispatchers.IO) { describe(file.path) } }
                } ?: return@launch
                val picked = ListedProgram(program)
                val key = picked.key
                val row = installed?.firstOrNull { it.key == key } ?: picked.also { others = others.orEmpty() + (key to it) }
                query = ""
                focusManager.clearFocus()
                onSelect(row.program.path, true)
                added = key
            } finally {
                picking = false
            }
        }
    }

    CompositionLocalProvider(LocalTextStyle provides localizedTextStyle) {
        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(
                    Brush.verticalGradient(
                        listOf(UacColors.BackgroundTop, UacColors.BackgroundMiddle, UacColors.BackgroundBottom),
                    ),
                ),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(WindowInsets.safeDrawing.asPaddingValues()),
            ) {
                WideSplitColumn(
                    headerPadding = 16.dp,
                    header = {
                        Spacer(Modifier.height(8.dp))
                        if (!searchMode) {
                            HomeHeader(
                                accent = UacColors.DisconnectedBlue,
                                compact = true,
                                onMenuClick = onMenuClick,
                                modifier = Modifier.fillMaxWidth(),
                            )
                        }
                    },
                ) {
                    BoxWithConstraints(Modifier.fillMaxWidth().weight(1f)) {
                        val upperRoom = if (view.mode == SplitMode.ALL) maxHeight else (maxHeight - ListRoom).coerceAtLeast(0.dp)
                        Column(Modifier.fillMaxSize()) {
                            if (!searchMode) {
                                Column(Modifier.heightIn(max = upperRoom).verticalScroll(rememberScrollState())) {
                                    BypassTitle()
                                    RoutingModeRadioList(
                                        selected = view.mode,
                                        onSelect = onMode,
                                        modifier = Modifier.fillMaxWidth(),
                                    )
                                    if (view.note != null && view.mode != SplitMode.ALL) BypassNoteCard(view.note)
                                }
                            } else {
                                Spacer(Modifier.height(8.dp))
                            }

                            if (view.mode == SplitMode.ALL) {
                                AllAppsSentence(view.note)
                                return@Column
                            }

                            Spacer(Modifier.height(if (searchMode) 4.dp else 12.dp))
                            OutlinedTextField(
                                value = query,
                                onValueChange = { query = it },
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .height(58.dp)
                                    .onFocusChanged { searchFocused = it.isFocused }
                                    .then(
                                        if (filteredApps.isNotEmpty()) {
                                            Modifier.dpadDownMovesFocus(listStartFocus) {
                                                keyboardController?.hide()
                                            }
                                        } else {
                                            Modifier
                                        },
                                    ),
                                singleLine = true,
                                shape = RoundedCornerShape(15.dp),
                                textStyle = LocalTextStyle.current.copy(fontSize = 14.sp),
                                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                keyboardActions = KeyboardActions(
                                    onDone = {
                                        keyboardController?.hide()
                                        focusManager.clearFocus()
                                    },
                                ),
                                placeholder = {
                                    Text(homeText("Search apps", "جست‌وجوی برنامه‌ها"), color = UacColors.TextSecondary, fontSize = 14.sp)
                                },
                                leadingIcon = {
                                    Icon(Icons.Outlined.Search, contentDescription = null, tint = UacColors.TextSecondary)
                                },
                                trailingIcon = if (searchMode) {
                                    {
                                        RemoteIconButton(
                                            onClick = {
                                                query = ""
                                                keyboardController?.hide()
                                                focusManager.clearFocus()
                                            },
                                        ) {
                                            Icon(
                                                Icons.Outlined.Close,
                                                contentDescription = homeText("Close search", "بستن جست‌وجو"),
                                                tint = UacColors.TextSecondary,
                                            )
                                        }
                                    }
                                } else {
                                    null
                                },
                                colors = OutlinedTextFieldDefaults.colors(
                                    focusedTextColor = UacColors.TextPrimary,
                                    unfocusedTextColor = UacColors.TextPrimary,
                                    focusedBorderColor = UacColors.DisconnectedBlue,
                                    unfocusedBorderColor = UacColors.CardBorder,
                                    cursorColor = UacColors.DisconnectedBlue,
                                    focusedContainerColor = Color(0x99101C29),
                                    unfocusedContainerColor = Color(0x66101C29),
                                ),
                            )
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(top = 11.dp, bottom = 7.dp),
                                horizontalArrangement = Arrangement.SpaceBetween,
                                verticalAlignment = Alignment.CenterVertically,
                            ) {
                                val applicationsLabel = homeText("Applications", "برنامه‌ها")
                                val selectedLabel = homeText("${selected.size} selected", "${selected.size} انتخاب‌شده")
                                if (isPersian) {
                                    Text(selectedLabel, color = UacColors.DisconnectedBlue, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                    Text(applicationsLabel, color = UacColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                                } else {
                                    Text(applicationsLabel, color = UacColors.TextPrimary, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                                    Text(selectedLabel, color = UacColors.DisconnectedBlue, fontSize = 13.sp, fontWeight = FontWeight.Medium)
                                }
                            }
                            if (apps == null) {
                                Box(Modifier.fillMaxWidth().height(90.dp), contentAlignment = Alignment.Center) {
                                    CircularProgressIndicator(
                                        color = UacColors.DisconnectedBlue,
                                        modifier = Modifier.size(26.dp),
                                        strokeWidth = 2.dp,
                                    )
                                }
                            } else {
                                LazyColumn(
                                    state = appListState,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .weight(1f),
                                    verticalArrangement = Arrangement.spacedBy(7.dp),
                                ) {
                                    itemsIndexed(filteredApps, key = { _, app -> app.key }) { index, app ->
                                        AppSelectionRow(
                                            app = app,
                                            selected = app.key in selected,
                                            loadIcon = { path ->
                                                iconTurns.withPermit {
                                                    withContext(Dispatchers.IO) { orNull("reading an icon") { loadIcon(path) } }
                                                }
                                            },
                                            onSelectedChange = { on ->
                                                keyboardController?.hide()
                                                onSelect(app.program.path, on)
                                            },
                                            modifier = if (index == 0) Modifier.focusRequester(listStartFocus) else Modifier,
                                        )
                                    }
                                    item { Spacer(Modifier.height(12.dp)) }
                                }
                            }
                        }
                    }
                    if (view.mode != SplitMode.ALL) {
                        AddProgramButton(onClick = ::addProgram, modifier = Modifier.padding(top = 8.dp, bottom = 12.dp))
                    }
                }
            }
        }
    }
}

@Composable
private fun BypassTitle() {
    Spacer(Modifier.height(2.dp))
    Text(
        text = homeText("App Bypass", "عبور انتخابی برنامه‌ها"),
        color = UacColors.TextPrimary,
        fontSize = 22.sp,
        fontWeight = FontWeight.Bold,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
    )
    Spacer(Modifier.height(2.dp))
    Text(
        text = homeText(
            "Choose which apps should use VPN and which should go direct",
            "مشخص کن کدوم برنامه‌ها ${bypassLtr("VPN")} داشته باشن و کدوم مستقیم",
        ),
        color = UacColors.TextSecondary,
        fontSize = 12.5.sp,
        textAlign = TextAlign.Center,
        modifier = Modifier.fillMaxWidth(),
    )
    Spacer(Modifier.height(12.dp))
}

@Composable
private fun ColumnScope.AllAppsSentence(note: BypassNote?) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .weight(1f),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = when (note) {
                BypassNote.WHOLE_COMPUTER_OFF -> homeText(
                    "“Whole computer” is off in the settings, so only browsers and some programs are connected.",
                    "گزینهٔ «کل کامپیوتر» در تنظیمات خاموش است، برای همین فقط مرورگرها و بعضی برنامه‌ها وصل می‌شوند.",
                )
                BypassNote.PROXY_ONLY -> homeText(
                    "Right now only browsers and some programs are connected.",
                    "الان فقط مرورگرها و بعضی برنامه‌ها وصل‌اند.",
                )
                else -> homeText(
                    "All installed apps are routed through the VPN.",
                    "همه برنامه‌های نصب‌شده از ${bypassLtr("VPN")} عبور می‌کنن.",
                )
            },
            color = UacColors.TextSecondary,
            fontSize = 13.sp,
            textAlign = TextAlign.Center,
            style = sentenceStyle(),
        )
    }
}

@Composable
private fun sentenceStyle(): TextStyle =
    if (LocalHomePersian.current) LocalTextStyle.current.copy(textDirection = TextDirection.Rtl) else LocalTextStyle.current

@Composable
private fun BypassNoteCard(note: BypassNote) {
    val shape = RoundedCornerShape(14.dp)
    Spacer(Modifier.height(6.dp))
    Text(
        text = when (note) {
            BypassNote.WHOLE_COMPUTER_OFF -> homeText(
                "This only works while “Whole computer” is on in the settings.",
                "این بخش فقط وقتی کار می‌کند که «کل کامپیوتر» در تنظیمات روشن باشد.",
            )
            BypassNote.PROXY_ONLY -> homeText(
                "Right now only browsers and some programs are connected, so the choice of programs has no effect.",
                "الان فقط مرورگرها و بعضی برنامه‌ها وصل‌اند، برای همین انتخاب برنامه‌ها اثری ندارد.",
            )
            BypassNote.PROXY_KEPT -> homeText(
                "A proxy was already set in Windows before connecting. So in this connection browsers and other programs " +
                    "that follow that setting use the VPN, whatever is chosen here.",
                "قبل از وصل شدن، در ویندوز یک پروکسی تنظیم شده بود. برای همین در این اتصال مرورگرها و برنامه‌هایی که از آن تنظیم " +
                    "پیروی می‌کنند از ${bypassLtr("VPN")} رد می‌شوند، هر چه اینجا انتخاب شده باشد.",
            )
            BypassNote.OLD_HELPER -> homeText(
                "A file of the app is from an older version. Please install the app again.",
                "یکی از فایل‌های برنامه قدیمی است. لطفاً برنامه را دوباره نصب کنید.",
            )
        },
        color = UacColors.DisconnectingAmber,
        fontSize = 12.5.sp,
        lineHeight = 19.sp,
        style = sentenceStyle(),
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(Color(0x990B1622))
            .border(1.dp, UacColors.DisconnectingAmber.copy(alpha = 0.35f), shape)
            .padding(horizontal = 12.dp, vertical = 9.dp),
    )
}

@Composable
private fun RoutingModeRadioList(
    selected: SplitMode,
    onSelect: (SplitMode) -> Unit,
    modifier: Modifier = Modifier,
) {
    val isPersian = LocalHomePersian.current
    Column(
        modifier = modifier,
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        RoutingModes.forEach { item ->
            val active = selected == item.mode
            val label = homeText(item.english, item.persian)
            val shape = RoundedCornerShape(14.dp)
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .heightIn(min = 52.dp)
                    .clip(shape)
                    .background(if (active) Color(0xCC0C3558) else Color(0x990B1622))
                    .border(
                        if (active) 1.5.dp else 1.dp,
                        if (active) Color(0xFF2BB4FF) else UacColors.CardBorder,
                        shape,
                    )
                    .clickable { onSelect(item.mode) }
                    .padding(horizontal = 10.dp, vertical = 8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                val control = @Composable {
                    RadioButton(
                        selected = active,
                        onClick = null,
                        colors = RadioButtonDefaults.colors(
                            selectedColor = Color(0xFF32C2FF),
                            unselectedColor = Color(0xFF7E93A8),
                        ),
                    )
                }
                if (isPersian) {
                    control()
                    Spacer(Modifier.width(6.dp))
                }
                Text(
                    text = label,
                    color = if (active) UacColors.TextPrimary else Color(0xFFC2D3E2),
                    fontSize = 13.5.sp,
                    lineHeight = 19.sp,
                    fontWeight = if (active) FontWeight.SemiBold else FontWeight.Medium,
                    modifier = Modifier.weight(1f),
                )
                if (!isPersian) {
                    Spacer(Modifier.width(6.dp))
                    control()
                }
            }
        }
    }
}

@Composable
private fun AppSelectionRow(
    app: ListedProgram,
    selected: Boolean,
    loadIcon: suspend (path: String) -> ImageBitmap?,
    onSelectedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
) {
    var icon by remember(app) { mutableStateOf<ImageBitmap?>(null) }
    LaunchedEffect(app) {
        if (!app.gone) icon = loadIcon(app.program.path)
    }
    val shape = RoundedCornerShape(15.dp)
    val isPersian = LocalHomePersian.current
    val focusRequester = remember { FocusRequester() }
    var restoreFocus by remember { mutableStateOf(false) }
    LaunchedEffect(selected) {
        if (!restoreFocus) return@LaunchedEffect
        restoreFocus = false
        runCatching { focusRequester.requestFocus() }
    }
    Row(
        modifier = modifier
            .fillMaxWidth()
            .focusRequester(focusRequester)
            .clip(shape)
            .background(if (selected) Color(0xCC0B2940) else Color(0xA30D1926))
            .border(1.dp, if (selected) Color(0xAA299EFF) else UacColors.CardBorder, shape)
            .clickable {
                restoreFocus = true
                onSelectedChange(!selected)
            }
            .padding(horizontal = 13.dp, vertical = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        if (isPersian) {
            AppSelectionControl(selected = selected)
            Spacer(Modifier.width(8.dp))
            AppIdentity(app = app, modifier = Modifier.weight(1f))
            Spacer(Modifier.width(12.dp))
            AppIcon(app = app, icon = icon)
        } else {
            AppIcon(app = app, icon = icon)
            Spacer(Modifier.width(12.dp))
            AppIdentity(app = app, modifier = Modifier.weight(1f))
            Spacer(Modifier.width(8.dp))
            AppSelectionControl(selected = selected)
        }
    }
}

@Composable
private fun AppIcon(app: ListedProgram, icon: ImageBitmap?) {
    if (icon != null) {
        Image(icon, contentDescription = null, modifier = Modifier.size(46.dp).clip(RoundedCornerShape(11.dp)))
    } else {
        Box(
            Modifier.size(46.dp).background(Color(0x25299EFF), RoundedCornerShape(11.dp)),
            contentAlignment = Alignment.Center,
        ) {
            Text(app.program.name.take(1).uppercase(), color = UacColors.DisconnectedBlue, fontSize = 17.sp, fontWeight = FontWeight.Bold)
        }
    }
}

@Composable
private fun AppIdentity(app: ListedProgram, modifier: Modifier = Modifier) {
    Column(modifier) {
        Text(
            app.program.name,
            color = UacColors.TextPrimary,
            fontSize = 15.5.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            style = LocalTextStyle.current.copy(textDirection = TextDirection.Ltr),
            modifier = Modifier.fillMaxWidth(),
        )
        Spacer(Modifier.height(2.dp))
        val base = LocalTextStyle.current.copy(fontSize = 12.sp, textDirection = TextDirection.Ltr)
        val style = if (LocalHomePersian.current && !app.gone) base.copy(fontFamily = FontFamily.Default) else base
        BoxWithConstraints(Modifier.fillMaxWidth()) {
            val measurer = rememberTextMeasurer()
            val room = constraints.maxWidth
            Text(
                if (app.gone) {
                    homeText("File not found", "فایل پیدا نشد")
                } else {
                    remember(app.program.path, room, style, measurer) {
                        isolateFolders(
                            shortPath(app.program.path) { text ->
                                measurer.measure(isolateFolders(text), style, softWrap = false, maxLines = 1).size.width <= room
                            },
                        )
                    }
                },
                color = UacColors.TextSecondary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                style = style,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun AppSelectionControl(selected: Boolean) {
    RadioButton(
        selected = selected,
        onClick = null,
        colors = RadioButtonDefaults.colors(
            selectedColor = UacColors.DisconnectedBlue,
            unselectedColor = UacColors.TextSecondary,
        ),
    )
}

@Composable
private fun AddProgramButton(onClick: () -> Unit, modifier: Modifier = Modifier) {
    val shape = RoundedCornerShape(15.dp)
    val isPersian = LocalHomePersian.current
    Row(
        modifier = modifier
            .fillMaxWidth()
            .height(48.dp)
            .clip(shape)
            .background(Color(0xCC0C3558))
            .border(1.dp, Color(0xAA299EFF), shape)
            .clickable(role = Role.Button, onClick = onClick)
            .padding(horizontal = 13.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp, Alignment.CenterHorizontally),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val icon = @Composable {
            Icon(Icons.Outlined.Add, contentDescription = null, tint = UacColors.DisconnectedBlue, modifier = Modifier.size(20.dp))
        }
        if (!isPersian) icon()
        Text(
            homeText("Add a program", "افزودن برنامه"),
            color = UacColors.TextPrimary,
            fontSize = 14.sp,
            fontWeight = FontWeight.SemiBold,
            maxLines = 1,
        )
        if (isPersian) icon()
    }
}

internal fun shortPath(path: String, fits: (String) -> Boolean): String {
    if (fits(path)) return path
    val name = path.substringAfterLast('\\')
    if (name == path) return path
    var kept = 0
    var tooMuch = path.length - name.length
    if (!fits("…\\$name")) return name
    while (tooMuch - kept > 1) {
        val middle = (kept + tooMuch) / 2
        if (fits("${path.take(middle)}…\\$name")) kept = middle else tooMuch = middle
    }
    return "${path.take(kept)}…\\$name"
}

private fun isolateFolders(path: String): String =
    path.split('\\').joinToString("\\") { part -> if (part.any { it in '\u0590'..'\u08FF' }) "\u2068$part\u2069" else part }
