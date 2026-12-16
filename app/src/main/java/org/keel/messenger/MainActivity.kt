package org.keel.messenger

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.NavigationRailItemDefaults
import androidx.compose.material3.VerticalDivider
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private data class KeelPalette(
    val canvas: Color,
    val surface: Color,
    val ink: Color,
    val muted: Color,
    val line: Color,
    val forest: Color,
    val forestDeep: Color,
    val forestSoft: Color,
    val sage: Color,
    val clay: Color,
    val sand: Color,
    val chatCanvas: Color,
    val outgoingBubble: Color,
    val onPrimary: Color
)

private val LightKeelPalette = KeelPalette(
    canvas = Color(0xFFF4F2EB),
    surface = Color(0xFFFFFEFA),
    ink = Color(0xFF202B27),
    muted = Color(0xFF626A64),
    line = Color(0xFFE6E3DA),
    forest = Color(0xFF315B49),
    forestDeep = Color(0xFF243F34),
    forestSoft = Color(0xFFE8EFE9),
    sage = Color(0xFF8FA796),
    clay = Color(0xFF985A40),
    sand = Color(0xFFF1E9DB),
    chatCanvas = Color(0xFFF0EEE6),
    outgoingBubble = Color(0xFFE3EEE5),
    onPrimary = Color.White
)

private val DarkKeelPalette = KeelPalette(
    canvas = Color(0xFF101A15),
    surface = Color(0xFF1A2520),
    ink = Color(0xFFE8EFEA),
    muted = Color(0xFFB4C1B9),
    line = Color(0xFF34443A),
    forest = Color(0xFFA4C8AF),
    forestDeep = Color(0xFF203B2F),
    forestSoft = Color(0xFF293E33),
    sage = Color(0xFF91AA99),
    clay = Color(0xFFE0A485),
    sand = Color(0xFF40382D),
    chatCanvas = Color(0xFF121D17),
    outgoingBubble = Color(0xFF294337),
    onPrimary = Color(0xFF102018)
)

private val LocalKeelPalette = staticCompositionLocalOf { LightKeelPalette }

private val CanvasBg: Color
    @Composable get() = LocalKeelPalette.current.canvas
private val SurfaceWhite: Color
    @Composable get() = LocalKeelPalette.current.surface
private val Ink: Color
    @Composable get() = LocalKeelPalette.current.ink
private val Muted: Color
    @Composable get() = LocalKeelPalette.current.muted
private val Line: Color
    @Composable get() = LocalKeelPalette.current.line
private val Forest: Color
    @Composable get() = LocalKeelPalette.current.forest
private val ForestDeep: Color
    @Composable get() = LocalKeelPalette.current.forestDeep
private val ForestSoft: Color
    @Composable get() = LocalKeelPalette.current.forestSoft
private val Sage: Color
    @Composable get() = LocalKeelPalette.current.sage
private val Clay: Color
    @Composable get() = LocalKeelPalette.current.clay
private val Sand: Color
    @Composable get() = LocalKeelPalette.current.sand
private val ChatCanvas: Color
    @Composable get() = LocalKeelPalette.current.chatCanvas
private val OutgoingBubble: Color
    @Composable get() = LocalKeelPalette.current.outgoingBubble
private val OnPrimary: Color
    @Composable get() = LocalKeelPalette.current.onPrimary


class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            KeelTheme {
                KeelRoot()
            }
        }
    }
}

internal enum class KeelWindowMode {
    COMPACT,
    MEDIUM,
    EXPANDED
}

internal fun resolveKeelWindowMode(widthDp: Int): KeelWindowMode = when {
    widthDp >= 840 -> KeelWindowMode.EXPANDED
    widthDp >= 600 -> KeelWindowMode.MEDIUM
    else -> KeelWindowMode.COMPACT
}

private enum class KeelTab(val label: String, val icon: String) {
    CHATS("Chats", "chat"),
    SPACES("Spaces", "spaces"),
    VAULT("Vault", "vault"),
    PROFILE("Profile", "profile")
}

private data class Conversation(
    val id: String,
    val name: String,
    val handle: String,
    val preview: String,
    val time: String,
    val initials: String,
    val tint: Color,
    val unread: Int = 0,
    val group: Boolean = false,
    val pinned: Boolean = false,
    val verified: Boolean = false
)

private data class PreviewMessage(
    val body: String,
    val time: String,
    val outgoing: Boolean
)

private data class SpacePreview(
    val name: String,
    val description: String,
    val members: String,
    val tint: Color,
    val accent: Color,
    val sampleActivity: String
)

private val demoConversations = listOf(
    Conversation("nadia", "Nadia Rahman", "@nadia.r", "The final layout feels much calmer now.", "9:41", "NR", Color(0xFFE9DCCB), 2, pinned = true),
    Conversation("studio", "Studio North", "3 members", "You: Sent the reference board.", "Yesterday", "SN", Color(0xFFDCE6DD), group = true, pinned = true),
    Conversation("imran", "Imran Hossain", "@imran.h", "Voice note · 0:18", "Mon", "IH", Color(0xFFE8DCEB)),
    Conversation("field", "Field Notes", "5 members", "Maliha: Added two new sources.", "Sun", "FN", Color(0xFFE9E4D1), group = true),
    Conversation("sami", "Sami Ahmed", "@sami.a", "That works. Thank you!", "Sat", "SA", Color(0xFFDDE4EB))
)

private val demoSpaces = listOf(
    SpacePreview("Studio North", "A shared place for briefs, files and decisions.", "3 PEOPLE", Color(0xFFDCE6DD), Color(0xFF315B49), "Reference board shared"),
    SpacePreview("Field Notes", "Collect sources, annotations and references together.", "5 PEOPLE", Color(0xFFE8EDE6), Color(0xFF315B49), "Two source notes collected"),
    SpacePreview("Weekend Plan", "A lightweight plan with tasks, polls and a timeline.", "2 PEOPLE", Color(0xFFF1E9DB), Color(0xFF985A40), "Weekend poll ready")
)

@Composable
private fun KeelTheme(content: @Composable () -> Unit) {
    val darkTheme = isSystemInDarkTheme()
    val palette = if (darkTheme) DarkKeelPalette else LightKeelPalette
    val scheme = if (darkTheme) {
        darkColorScheme(
            primary = palette.forest,
            onPrimary = palette.onPrimary,
            background = palette.canvas,
            onBackground = palette.ink,
            surface = palette.surface,
            onSurface = palette.ink,
            surfaceVariant = palette.forestSoft,
            onSurfaceVariant = palette.muted,
            outline = palette.line
        )
    } else {
        lightColorScheme(
            primary = palette.forest,
            onPrimary = palette.onPrimary,
            background = palette.canvas,
            onBackground = palette.ink,
            surface = palette.surface,
            onSurface = palette.ink,
            surfaceVariant = palette.forestSoft,
            onSurfaceVariant = palette.muted,
            outline = palette.line
        )
    }

    CompositionLocalProvider(LocalKeelPalette provides palette) {
        MaterialTheme(colorScheme = scheme, content = content)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun KeelRoot() {
    val appContext = LocalContext.current.applicationContext
    val previewPreferences = remember(appContext) {
        appContext.getSharedPreferences("keel_preview", android.content.Context.MODE_PRIVATE)
    }
    var showOnboarding by remember {
        mutableStateOf(!previewPreferences.getBoolean("onboarding_dismissed", false))
    }
    var onboardingEntryStep by remember { mutableStateOf(0) }
    var selectedTab by remember { mutableStateOf(KeelTab.CHATS) }
    var activeConversation by remember { mutableStateOf<Conversation?>(null) }
    var showNewChat by remember { mutableStateOf(false) }
    var featureNotice by remember { mutableStateOf<String?>(null) }
    val activity = LocalContext.current as? Activity

    DisposableEffect(selectedTab, activeConversation, activity) {
        val protectWindow = selectedTab == KeelTab.VAULT && activeConversation == null
        if (protectWindow) {
            activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        } else {
            activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
    }

    BackHandler(enabled = activeConversation != null) {
        activeConversation = null
    }

    if (showOnboarding) {
        OnboardingScreen(
            initialStep = onboardingEntryStep,
            onExplore = {
                previewPreferences.edit().putBoolean("onboarding_dismissed", true).apply()
                showOnboarding = false
                onboardingEntryStep = 0
            }
        )
    } else {
    Surface(modifier = Modifier.fillMaxSize(), color = CanvasBg) {
        BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
            val windowMode = resolveKeelWindowMode(maxWidth.value.toInt())
            val isWide = windowMode != KeelWindowMode.COMPACT
            val isExpanded = windowMode == KeelWindowMode.EXPANDED

            Scaffold(
                containerColor = CanvasBg,
                contentWindowInsets = WindowInsets(0, 0, 0, 0),
                bottomBar = {
                    if (!isWide && activeConversation == null) {
                        NavigationBar(
                            containerColor = SurfaceWhite,
                            tonalElevation = 0.dp,
                            modifier = Modifier.border(width = 0.7.dp, color = Line)
                        ) {
                            KeelTab.values().forEach { tab ->
                                NavigationBarItem(
                                    selected = selectedTab == tab,
                                    onClick = {
                                        selectedTab = tab
                                        activeConversation = null
                                    },
                                    icon = {
                                        KeelIcon(
                                            name = tab.icon,
                                            tint = if (selectedTab == tab) Forest else Muted,
                                            size = 22.dp
                                        )
                                    },
                                    label = {
                                        Text(
                                            text = tab.label,
                                            fontSize = 11.sp,
                                            fontWeight = if (selectedTab == tab) FontWeight.SemiBold else FontWeight.Medium,
                                            letterSpacing = 0.1.sp
                                        )
                                    },
                                    colors = NavigationBarItemDefaults.colors(
                                        selectedIconColor = Forest,
                                        selectedTextColor = Forest,
                                        indicatorColor = ForestSoft,
                                        unselectedIconColor = Muted,
                                        unselectedTextColor = Muted
                                    )
                                )
                            }
                        }
                    }
                }
            ) { padding ->
                Row(
                    modifier = Modifier.padding(padding).statusBarsPadding().imePadding()
                        .then(if (isWide || activeConversation != null) Modifier.navigationBarsPadding() else Modifier)
                        .fillMaxSize()
                ) {
                    if (isWide) {
                        NavigationRail(
                            containerColor = SurfaceWhite,
                            contentColor = Ink,
                            modifier = Modifier.border(width = 0.7.dp, color = Line)
                        ) {
                            KeelTab.values().forEach { tab ->
                                NavigationRailItem(
                                    selected = selectedTab == tab,
                                    onClick = {
                                        selectedTab = tab
                                        activeConversation = null
                                    },
                                    icon = {
                                        KeelIcon(
                                            name = tab.icon,
                                            tint = if (selectedTab == tab) Forest else Muted,
                                            size = 22.dp
                                        )
                                    },
                                    label = { Text(tab.label, fontSize = 10.sp) },
                                    alwaysShowLabel = true,
                                    colors = NavigationRailItemDefaults.colors(
                                        selectedIconColor = Forest,
                                        selectedTextColor = Forest,
                                        indicatorColor = ForestSoft,
                                        unselectedIconColor = Muted,
                                        unselectedTextColor = Muted
                                    )
                                )
                            }
                        }
                    }

                    if (isExpanded && selectedTab == KeelTab.CHATS) {
                        Row(modifier = Modifier.weight(1f).fillMaxSize()) {
                            Box(modifier = Modifier.width(380.dp).fillMaxSize()) {
                                InboxScreen(
                                    onConversationClick = { activeConversation = it },
                                    onNewChat = { showNewChat = true }
                                )
                            }
                            VerticalDivider(
                                modifier = Modifier.fillMaxHeight(),
                                color = Line,
                                thickness = 0.8.dp
                            )
                            Box(
                                modifier = Modifier.weight(1f).fillMaxSize()
                                    .background(ChatCanvas)
                            ) {
                                val selected = activeConversation
                                if (selected != null) {
                                    ChatPreviewScreen(
                                        conversation = selected,
                                        onBack = { activeConversation = null },
                                        onFeature = { featureNotice = it },
                                        showBackButton = false
                                    )
                                } else {
                                    WideChatEmptyState()
                                }
                            }
                        }
                    } else {
                        Box(
                            modifier = Modifier.weight(1f).fillMaxSize(),
                            contentAlignment = Alignment.TopCenter
                        ) {
                            Box(
                                modifier = Modifier.fillMaxHeight()
                                    .widthIn(max = if (isWide) 760.dp else Dp.Unspecified)
                                    .fillMaxWidth()
                            ) {
                                if (activeConversation != null) {
                                    ChatPreviewScreen(
                                        conversation = activeConversation!!,
                                        onBack = { activeConversation = null },
                                        onFeature = { featureNotice = it }
                                    )
                                } else {
                                    when (selectedTab) {
                                        KeelTab.CHATS -> InboxScreen(
                                            onConversationClick = { activeConversation = it },
                                            onNewChat = { showNewChat = true }
                                        )
                                        KeelTab.SPACES -> SpacesScreen(
                                            onFeature = { featureNotice = it }
                                        )
                                        KeelTab.VAULT -> VaultScreen()
                                        KeelTab.PROFILE -> AccountScreen(
                                            onFeature = { featureNotice = it },
                                            onAccountSetup = {
                                                onboardingEntryStep = 1
                                                showOnboarding = true
                                            }
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    }

    if (showNewChat) {
        AlertDialog(
            onDismissRequest = { showNewChat = false },
            containerColor = SurfaceWhite,
            title = {
                Text("Start a conversation", color = Ink, fontWeight = FontWeight.SemiBold, fontSize = 20.sp)
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text("Choose a sample contact to open a local preview thread.", color = Muted, fontSize = 12.sp, lineHeight = 17.sp)
                    Spacer(Modifier.height(5.dp))
                    demoConversations.forEach { contact ->
                        Row(
                            modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable {
                                activeConversation = contact
                                showNewChat = false
                            }.padding(vertical = 9.dp, horizontal = 4.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(11.dp)
                        ) {
                            Avatar(contact.initials, contact.tint, 39.dp)
                            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(contact.name, color = Ink, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                Text(contact.handle, color = Muted, fontSize = 10.sp)
                            }
                            KeelIcon("chevron", Forest, 17.dp)
                        }
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = { showNewChat = false }) { Text("Close", color = Forest) }
            }
        )
    }

    if (featureNotice != null) {
        AlertDialog(
            onDismissRequest = { featureNotice = null },
            containerColor = SurfaceWhite,
            title = { Text("KEEL preview", color = Ink, fontWeight = FontWeight.SemiBold) },
            text = { Text(featureNotice!!, color = Muted, fontSize = 13.sp, lineHeight = 19.sp) },
            confirmButton = {
                TextButton(onClick = { featureNotice = null }) { Text("Got it", color = Forest) }
            }
        )
    }
}

@Composable
private fun KeelMark() {
    Canvas(modifier = Modifier.size(19.dp)) {
        val w = size.width
        val h = size.height
        val ink = Color(0xFFF7F4EC)
        val sw = w * 0.12f
        drawLine(ink, androidx.compose.ui.geometry.Offset(w * 0.22f, h * 0.14f), androidx.compose.ui.geometry.Offset(w * 0.22f, h * 0.86f), sw, cap = StrokeCap.Square)
        drawLine(ink, androidx.compose.ui.geometry.Offset(w * 0.27f, h * 0.5f), androidx.compose.ui.geometry.Offset(w * 0.78f, h * 0.16f), sw, cap = StrokeCap.Square)
        drawLine(ink, androidx.compose.ui.geometry.Offset(w * 0.27f, h * 0.5f), androidx.compose.ui.geometry.Offset(w * 0.78f, h * 0.84f), sw, cap = StrokeCap.Square)
        drawCircle(Color(0xFFC7A574), radius = w * 0.07f, center = androidx.compose.ui.geometry.Offset(w * 0.86f, h * 0.16f))
    }
}

@Composable
private fun KeelWordmark() {
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(9.dp)) {
        Box(
            modifier = Modifier.size(34.dp).clip(RoundedCornerShape(10.dp)).background(ForestDeep),
            contentAlignment = Alignment.Center
        ) {
            KeelMark()
        }
        Text("KEEL", color = Ink, fontSize = 14.sp, fontWeight = FontWeight.Black, letterSpacing = 2.8.sp)
        Surface(color = Sand, shape = RoundedCornerShape(20.dp)) {
            Text("PREVIEW", color = Clay, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp, modifier = Modifier.padding(horizontal = 8.dp, vertical = 5.dp))
        }
    }
}

@Composable
private fun PageHeading(eyebrow: String, title: String, detail: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text(eyebrow.uppercase(), color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.35.sp)
        Text(title, color = Ink, fontFamily = FontFamily.Serif, fontSize = 31.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.45).sp, lineHeight = 37.sp)
        if (detail != null) {
            Text(detail, color = Muted, fontSize = 13.sp, lineHeight = 19.sp)
        }
    }
}

@Composable
private fun PreviewNotice() {
    Row(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(9.dp)).background(Sand).padding(horizontal = 11.dp, vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(Clay))
        Text("PREVIEW BUILD  ·  NETWORK FEATURES NOT CONNECTED", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.55.sp)
    }
}

@Composable
private fun InboxScreen(
    onConversationClick: (Conversation) -> Unit,
    onNewChat: () -> Unit
) {
    var search by remember { mutableStateOf("") }
    var searchVisible by remember { mutableStateOf(false) }
    var filter by remember { mutableStateOf("All") }
    val normalizedSearch = search.trim()
    val filtered = demoConversations.filter { conversation ->
        val matchesSearch = normalizedSearch.isEmpty() ||
            conversation.name.contains(normalizedSearch, ignoreCase = true) ||
            conversation.preview.contains(normalizedSearch, ignoreCase = true) ||
            conversation.handle.contains(normalizedSearch, ignoreCase = true)
        val matchesFilter = when (filter) {
            "Unread" -> conversation.unread > 0
            "Groups" -> conversation.group
            else -> true
        }
        matchesSearch && matchesFilter
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp).padding(top = 15.dp, bottom = 22.dp),
        verticalArrangement = Arrangement.spacedBy(19.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            KeelWordmark()
            Spacer(Modifier.weight(1f))
            HeaderAction("search", "Search conversations", onClick = {
                searchVisible = !searchVisible
                if (!searchVisible) search = ""
            })
            Spacer(Modifier.width(7.dp))
            HeaderAction("plus", "New conversation", onNewChat, selected = true)
        }

        Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Text("YOUR PRIVATE NETWORK", color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.6.sp)
            Row(verticalAlignment = Alignment.Bottom) {
                Text("Conversations", color = Ink, fontFamily = FontFamily.Serif, fontSize = 31.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.35).sp, modifier = Modifier.weight(1f))
                Text("05 PEOPLE", color = Muted, fontSize = 10.sp, letterSpacing = 0.8.sp, modifier = Modifier.padding(bottom = 6.dp))
            }
            Text("A quieter place for the people who matter.", color = Muted, fontSize = 13.sp)
        }

        if (searchVisible) {
            OutlinedTextField(
                value = search,
                onValueChange = { search = it },
                modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp),
                singleLine = true,
                label = { Text("Search chats", fontSize = 10.sp) },
                placeholder = { Text("Names or messages", fontSize = 12.sp, color = Muted) },
                leadingIcon = { KeelIcon("search", Muted, 19.dp) },
                trailingIcon = {
                    if (search.isNotBlank()) {
                        TextButton(onClick = { search = "" }) { Text("Clear", color = Forest, fontSize = 10.sp) }
                    }
                },
                shape = RoundedCornerShape(14.dp),
                colors = TextFieldDefaults.colors(
                    focusedContainerColor = SurfaceWhite,
                    unfocusedContainerColor = SurfaceWhite,
                    focusedIndicatorColor = Forest,
                    unfocusedIndicatorColor = Line,
                    focusedTextColor = Ink,
                    unfocusedTextColor = Ink,
                    cursorColor = Forest
                )
            )
        }

        Column(verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("YOUR CIRCLE", color = Ink, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, letterSpacing = 0.35.sp)
                Spacer(Modifier.weight(1f))
                Text("LOCAL PREVIEW", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp)
            }
            val circleLine = Sage.copy(alpha = 0.9f)
            Box(modifier = Modifier.fillMaxWidth().height(77.dp)) {
                Canvas(modifier = Modifier.fillMaxWidth().height(48.dp)) {
                    val centerY = 24.dp.toPx()
                    val edge = 26.dp.toPx()
                    drawLine(
                        color = circleLine,
                        start = androidx.compose.ui.geometry.Offset(edge, centerY),
                        end = androidx.compose.ui.geometry.Offset(size.width - edge, centerY),
                        strokeWidth = 1.4.dp.toPx(),
                        cap = StrokeCap.Round
                    )
                }
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.Top
                ) {
                    CircleContact("You", "ME", Sand, true, null)
                    CircleContact("Nadia", "NR", Color(0xFFE9DCCB), false) { onConversationClick(demoConversations[0]) }
                    CircleContact("Studio", "SN", Color(0xFFDCE6DD), false) { onConversationClick(demoConversations[1]) }
                    CircleContact("Imran", "IH", Color(0xFFE8DCEB), false) { onConversationClick(demoConversations[2]) }
                    CircleContact("Field", "FN", Color(0xFFE9E4D1), false) { onConversationClick(demoConversations[3]) }
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("All", "Unread", "Groups").forEach { item ->
                    FilterPill(item, selected = filter == item) { filter = item }
                }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("MESSAGES", color = Ink, fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                Spacer(Modifier.weight(1f))
                Text(filtered.size.toString().padStart(2, '0') + " THREADS", color = Muted, fontSize = 10.sp, letterSpacing = 0.8.sp)
            }
            Surface(
                color = SurfaceWhite,
                shape = RoundedCornerShape(18.dp),
                border = androidx.compose.foundation.BorderStroke(0.8.dp, Line),
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(horizontal = 14.dp)) {
                    if (filtered.isEmpty()) {
                        Column(
                            modifier = Modifier.fillMaxWidth().padding(vertical = 30.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(7.dp)
                        ) {
                            KeelIcon("search", Muted, 27.dp)
                            Text("No conversations found", color = Ink, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                            Text("Try another name or message.", color = Muted, fontSize = 11.sp)
                        }
                    } else {
                        filtered.forEachIndexed { index, conversation ->
                            ConversationRow(conversation) { onConversationClick(conversation) }
                            if (index != filtered.lastIndex) HorizontalDivider(color = Line, thickness = 0.65.dp)
                        }
                    }
                }
            }
        }

        Surface(color = ForestDeep, shape = RoundedCornerShape(17.dp), modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.padding(16.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(modifier = Modifier.size(39.dp).clip(RoundedCornerShape(12.dp)).background(Color(0xFF365C49)), contentAlignment = Alignment.Center) {
                    KeelIcon("shield", Color(0xFFDCE9DF), 21.dp)
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text("Privacy, made visible.", color = Color(0xFFF7F4EC), fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    Text("A clear view of devices, sessions and key trust.", color = Color(0xFFCAD6CD), fontSize = 10.sp, lineHeight = 14.sp)
                }
            }
        }
        PreviewNotice()
    }
}

@Composable
private fun CircleContact(
    name: String,
    initials: String,
    tint: Color,
    own: Boolean,
    onClick: (() -> Unit)? = null
) {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(5.dp),
        modifier = Modifier.width(52.dp).clip(RoundedCornerShape(12.dp))
            .clickable(enabled = onClick != null, role = Role.Button, onClickLabel = "Open $name conversation", onClick = { onClick?.invoke() })
    ) {
        Box(modifier = Modifier.size(48.dp).border(1.5.dp, if (own) Line else Sage, CircleShape).padding(3.dp)) {
            Box(modifier = Modifier.fillMaxSize().clip(CircleShape).background(tint), contentAlignment = Alignment.Center) {
                Text(initials, color = Color(0xFF202B27), fontSize = 10.sp, fontWeight = FontWeight.SemiBold)
            }
        }
        Text(name, color = Muted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
    }
}

@Composable
private fun FilterPill(label: String, selected: Boolean, onClick: () -> Unit) {
    Surface(
        modifier = Modifier.heightIn(min = 48.dp).clip(CircleShape).selectable(selected = selected, role = Role.RadioButton, onClick = onClick),
        color = if (selected) ForestDeep else SurfaceWhite,
        shape = CircleShape,
        border = androidx.compose.foundation.BorderStroke(0.8.dp, if (selected) ForestDeep else Line)
    ) {
        Text(
            label,
            color = if (selected) Color.White else Muted,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            modifier = Modifier.padding(horizontal = 16.dp, vertical = 9.dp)
        )
    }
}

@Composable
private fun HeaderAction(name: String, description: String, onClick: () -> Unit, selected: Boolean = false) {
    Surface(
        modifier = Modifier.size(48.dp).clip(CircleShape).clickable(role = Role.Button, onClickLabel = description, onClick = onClick),
        color = if (selected) ForestDeep else SurfaceWhite,
        shape = CircleShape,
        border = if (selected) null else androidx.compose.foundation.BorderStroke(0.8.dp, Line)
    ) {
        Box(contentAlignment = Alignment.Center) {
            KeelIcon(name, if (selected) Color.White else Ink, 18.dp)
        }
    }
}

@Composable
private fun Avatar(initials: String, tint: Color, size: Dp, verified: Boolean = false) {
    Box(modifier = Modifier.size(size)) {
        Box(
            modifier = Modifier.fillMaxSize().clip(RoundedCornerShape(size * 0.34f)).background(tint),
            contentAlignment = Alignment.Center
        ) {
            Text(initials, color = Color(0xFF202B27), fontSize = if (size > 42.dp) 12.sp else 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.25.sp)
        }
        if (verified) {
            Box(
                modifier = Modifier.align(Alignment.BottomEnd).size(11.dp).clip(CircleShape).background(Forest).border(1.2.dp, SurfaceWhite, CircleShape),
                contentAlignment = Alignment.Center
            ) {
                Text("✓", color = Color.White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun ConversationRow(conversation: Conversation, onClick: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(12.dp)).clickable(role = Role.Button, onClickLabel = "Open ${conversation.name} conversation", onClick = onClick).padding(vertical = 13.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(11.dp)
    ) {
        Avatar(conversation.initials, conversation.tint, 48.dp, conversation.verified)
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(5.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(conversation.name, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (conversation.pinned) KeelIcon("pin", Muted, 11.dp)
            }
            Text(conversation.preview, color = if (conversation.unread > 0) Ink else Muted, fontSize = 12.sp, fontWeight = if (conversation.unread > 0) FontWeight.Medium else FontWeight.Normal, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(conversation.time, color = Muted, fontSize = 10.sp)
            if (conversation.unread > 0) {
                Box(modifier = Modifier.clip(CircleShape).background(Forest).padding(horizontal = 6.dp, vertical = 3.dp)) {
                    Text(conversation.unread.toString(), color = OnPrimary, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                }
            } else if (conversation.group) {
                Text("GROUP", color = Muted, fontSize = 10.sp, letterSpacing = 0.7.sp)
            }
        }
    }
}

@Composable
private fun SpacesScreen(onFeature: (String) -> Unit) {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp).padding(top = 20.dp, bottom = 25.dp),
        verticalArrangement = Arrangement.spacedBy(17.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            KeelWordmark()
            Spacer(Modifier.weight(1f))
            HeaderAction("plus", "Create a space", onClick = {
                onFeature("Space creation will connect to account and group APIs during the integration phase. The cards shown here are sample workspaces.")
            })
        }
        PageHeading("Beyond the conversation", "Spaces", "Shared rooms for the projects, people and plans you care about.")
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("YOUR WORKSPACES", color = Ink, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.15.sp)
            Spacer(Modifier.weight(1f))
            Text("03 SAMPLE ROOMS", color = Muted, fontSize = 10.sp, letterSpacing = 0.7.sp)
        }
        demoSpaces.forEachIndexed { index, space ->
            SpaceCard(index + 1, space) {
                onFeature(space.name + " is a sample space in this preview. Member management, shared messages and file sync are not connected yet.")
            }
        }
        Surface(color = SurfaceWhite, shape = RoundedCornerShape(16.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, Line), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                KeelIcon("lock", Forest, 22.dp)
                Text("Private by design", color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text("Space membership and file permissions will be tied to verified device identity—not just an invite link.", color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
            }
        }
        PreviewNotice()
    }
}

@Composable
private fun SpaceCard(index: Int, space: SpacePreview, onClick: () -> Unit) {
    val featured = index == 1
    val darkTheme = isSystemInDarkTheme()
    val cardAccent = if (darkTheme) { if (index == 3) Clay else Forest } else space.accent
    val numberTile = if (darkTheme) ForestSoft else space.tint
    Surface(
        color = if (featured) ForestDeep else SurfaceWhite,
        shape = RoundedCornerShape(if (featured) 20.dp else 16.dp),
        border = if (featured) null else androidx.compose.foundation.BorderStroke(0.8.dp, Line),
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(if (featured) 20.dp else 16.dp)).clickable(role = Role.Button, onClickLabel = "Open ${space.name} workspace", onClick = onClick)
    ) {
        if (featured) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Surface(color = Color(0xFF365C49), shape = RoundedCornerShape(11.dp)) {
                        Text("01", color = Color(0xFFE4EEE6), fontSize = 11.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 11.dp, vertical = 9.dp))
                    }
                    Spacer(Modifier.weight(1f))
                    Text(space.members, color = Color(0xFFCAD6CD), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.75.sp)
                    Spacer(Modifier.width(6.dp))
                    KeelIcon("chevron", Color(0xFFDCE9DF), 16.dp)
                }
                Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                    Text("FEATURED PREVIEW SPACE", color = Color(0xFFB9CDBE), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                    Text(space.name, color = Color(0xFFF7F4EC), fontFamily = FontFamily.Serif, fontSize = 24.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.35).sp)
                    Text(space.description, color = Color(0xFFCAD6CD), fontSize = 13.sp, lineHeight = 19.sp)
                }
                HorizontalDivider(color = Color(0xFF466052), thickness = 0.75.dp)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                    Box(modifier = Modifier.size(31.dp).clip(RoundedCornerShape(10.dp)).background(Color(0xFF365C49)), contentAlignment = Alignment.Center) {
                        KeelIcon("document", Color(0xFFDCE9DF), 16.dp)
                    }
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("SAMPLE ACTIVITY", color = Color(0xFFB9CDBE), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp)
                        Text(space.sampleActivity, color = Color(0xFFF7F4EC), fontSize = 12.sp, fontWeight = FontWeight.Medium)
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("OPEN SPACE", color = Color(0xFFDCE9DF), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.0.sp)
                    Spacer(Modifier.weight(1f))
                    Text("PREVIEW WORKSPACE", color = Color(0xFFB9CDBE), fontSize = 10.sp, letterSpacing = 0.55.sp)
                }
            }
        } else {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 15.dp, vertical = 15.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                Box(modifier = Modifier.size(42.dp).clip(RoundedCornerShape(13.dp)).background(numberTile), contentAlignment = Alignment.Center) {
                    Text(index.toString().padStart(2, '0'), color = cardAccent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(space.name, color = Ink, fontSize = 16.sp, fontWeight = FontWeight.SemiBold)
                    Text(space.sampleActivity, color = Muted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
                    Text(space.members, color = cardAccent, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.65.sp)
                }
                KeelIcon("chevron", Muted, 17.dp)
            }
        }
    }
}

@Composable
private fun VaultScreen() {
    val context = LocalContext.current
    val vault = remember(context) { EncryptedVault(context.applicationContext) }
    val scope = rememberCoroutineScope()
    var notes by remember { mutableStateOf(emptyList<EncryptedVault.Note>()) }
    var title by remember { mutableStateOf("") }
    var body by remember { mutableStateOf("") }
    var loading by remember { mutableStateOf(true) }
    var saving by remember { mutableStateOf(false) }
    var status by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(vault) {
        try {
            notes = withContext(Dispatchers.IO) { vault.listNotes() }
        } catch (failure: Exception) {
            status = failure.message ?: "The private vault could not be opened."
        } finally {
            loading = false
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp).padding(top = 20.dp, bottom = 25.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        KeelWordmark()
        PageHeading("Only on this device", "Private vault", "A quiet place for notes you want to keep to yourself.")
        Surface(color = ForestDeep, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(9.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    KeelIcon("lock", Color(0xFFDCE9DF), 17.dp)
                    Text("LOCAL ENCRYPTION", color = Color(0xFFDCE9DF), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                }
                Text("Your private notes stay sealed on this device.", color = Color(0xFFF7F4EC), fontSize = 19.sp, fontWeight = FontWeight.SemiBold, lineHeight = 24.sp, letterSpacing = (-0.35).sp)
                Text("AES-256-GCM  ·  Android Keystore  ·  No cloud sync", color = Color(0xFFCAD6CD), fontSize = 10.sp)
            }
        }
        Surface(color = SurfaceWhite, shape = RoundedCornerShape(16.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, Line), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(15.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("NEW PRIVATE NOTE", color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                OutlinedTextField(
                    value = title,
                    onValueChange = { title = it.take(100) },
                    modifier = Modifier.fillMaxWidth(),
                    singleLine = true,
                    label = { Text("Title") },
                    shape = RoundedCornerShape(11.dp),
                    colors = TextFieldDefaults.colors(focusedContainerColor = CanvasBg, unfocusedContainerColor = CanvasBg, focusedIndicatorColor = Forest, unfocusedIndicatorColor = Line)
                )
                OutlinedTextField(
                    value = body,
                    onValueChange = { if (it.length <= 100_000) body = it },
                    modifier = Modifier.fillMaxWidth().height(120.dp),
                    label = { Text("Write something private…") },
                    shape = RoundedCornerShape(11.dp),
                    colors = TextFieldDefaults.colors(focusedContainerColor = CanvasBg, unfocusedContainerColor = CanvasBg, focusedIndicatorColor = Forest, unfocusedIndicatorColor = Line)
                )
                Button(
                    onClick = {
                        val pendingTitle = title
                        val pendingBody = body
                        scope.launch {
                            saving = true
                            status = null
                            try {
                                withContext(Dispatchers.IO) { vault.saveNote(pendingTitle, pendingBody) }
                                notes = withContext(Dispatchers.IO) { vault.listNotes() }
                                title = ""
                                body = ""
                                status = "Encrypted and saved on this device."
                            } catch (failure: Exception) {
                                status = failure.message ?: "The note could not be saved."
                            } finally {
                                saving = false
                            }
                        }
                    },
                    enabled = title.isNotBlank() && !saving,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(11.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = ForestDeep, disabledContainerColor = Color(0xFFD9DED9))
                ) {
                    Text(if (saving) "SEALING NOTE…" else "SAVE PRIVATE NOTE", fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.8.sp)
                }
            }
        }
        if (status != null) {
            Text(status!!, color = if (status!!.contains("saved", ignoreCase = true)) Forest else Clay, fontSize = 10.sp, lineHeight = 15.sp)
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("YOUR NOTES", color = Ink, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
            Spacer(Modifier.weight(1f))
            Text(notes.size.toString() + " / 100", color = Muted, fontSize = 10.sp)
        }
        when {
            loading -> Text("Opening encrypted vault…", color = Muted, fontSize = 11.sp)
            notes.isEmpty() -> {
                Surface(color = SurfaceWhite, shape = RoundedCornerShape(14.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, Line), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(20.dp), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(7.dp)) {
                        KeelIcon("note", Muted, 25.dp)
                        Text("Nothing here yet", color = Ink, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        Text("Your first note will be encrypted before it is saved.", color = Muted, fontSize = 10.sp, textAlign = TextAlign.Center)
                    }
                }
            }
            else -> notes.forEach { note ->
                Surface(color = SurfaceWhite, shape = RoundedCornerShape(13.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, Line), modifier = Modifier.fillMaxWidth()) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Text(note.title, color = Ink, fontSize = 13.sp, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
                            TextButton(onClick = {
                                scope.launch {
                                    try {
                                        withContext(Dispatchers.IO) { vault.deleteNote(note.id) }
                                        notes = withContext(Dispatchers.IO) { vault.listNotes() }
                                        status = "Private note deleted."
                                    } catch (failure: Exception) {
                                        status = failure.message ?: "The note could not be deleted."
                                    }
                                }
                            }) { Text("Delete", color = Clay, fontSize = 10.sp) }
                        }
                        Text(note.body.ifBlank { "Empty note" }, color = Muted, fontSize = 11.sp, lineHeight = 16.sp, maxLines = 5, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
        Text("Vault is local-only in this build. Cloud archive, biometric gate and recovery are separate roadmap items.", color = Muted, fontSize = 10.sp, lineHeight = 14.sp)
        PreviewNotice()
    }
}

internal fun normalizeKeelUsername(value: String): String =
    value.trim().removePrefix("@").lowercase()

internal fun isValidKeelUsername(value: String): Boolean {
    val normalized = normalizeKeelUsername(value)
    return Regex("^[a-z][a-z0-9_.]{2,23}$").matches(normalized)
}

internal fun isValidKeelPhone(value: String): Boolean {
    if (value.isBlank()) return true
    return Regex("^\\+[1-9][0-9]{7,14}$").matches(value.trim())
}

internal fun shouldRetainKeelPhoneDiscoveryConsent(
    previousPhone: String,
    nextPhone: String,
    currentlyAllowed: Boolean
): Boolean {
    return currentlyAllowed &&
        previousPhone.trim() == nextPhone.trim() &&
        nextPhone.isNotBlank() &&
        isValidKeelPhone(nextPhone)
}

internal fun maskKeelPhone(value: String): String {
    val trimmed = value.trim()
    if (trimmed.isBlank()) return "Not linked"
    if (!isValidKeelPhone(trimmed)) return "Invalid preview number"
    val digits = trimmed.filter { it.isDigit() }
    val hiddenCount = (digits.length - 4).coerceAtLeast(0)
    return "+" + "•".repeat(hiddenCount) + digits.takeLast(4)
}

@Composable
private fun OnboardingScreen(initialStep: Int, onExplore: () -> Unit) {
    var step by remember { mutableStateOf(initialStep.coerceIn(0, 2)) }
    var username by remember { mutableStateOf("") }
    var phone by remember { mutableStateOf("") }
    var allowPhoneDiscovery by remember { mutableStateOf(false) }
    var attemptedContinue by remember { mutableStateOf(false) }

    val normalizedUsername = normalizeKeelUsername(username)
    val usernameValid = isValidKeelUsername(username)
    val phoneValid = isValidKeelPhone(phone)
    val canContinue = usernameValid && phoneValid

    BackHandler {
        if (step > 0) {
            step -= 1
            attemptedContinue = false
        } else {
            onExplore()
        }
    }

    BoxWithConstraints(
        modifier = Modifier.fillMaxSize().background(CanvasBg)
            .statusBarsPadding().navigationBarsPadding().imePadding()
    ) {
        val wide = maxWidth >= 600.dp
        Column(
            modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
                .padding(horizontal = if (wide) 32.dp else 22.dp, vertical = 18.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Box(
                modifier = Modifier.fillMaxWidth().widthIn(max = 560.dp),
                contentAlignment = Alignment.CenterStart
            ) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    KeelWordmark()
                    Spacer(Modifier.weight(1f))
                    if (step > 0) {
                        TextButton(onClick = onExplore) {
                            Text("Skip preview", color = Muted, fontSize = 12.sp)
                        }
                    }
                }
            }

            Column(
                modifier = Modifier.fillMaxWidth().widthIn(max = 560.dp),
                verticalArrangement = Arrangement.spacedBy(18.dp)
            ) {
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    repeat(3) { index ->
                        Box(
                            modifier = Modifier.weight(1f).height(3.dp)
                                .clip(CircleShape)
                                .background(if (index <= step) Forest else Line)
                        )
                    }
                }

                when (step) {
                    0 -> {
                        Surface(
                            color = ForestDeep,
                            shape = RoundedCornerShape(26.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(24.dp),
                                verticalArrangement = Arrangement.spacedBy(18.dp)
                            ) {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Box(
                                        modifier = Modifier.size(48.dp)
                                            .clip(RoundedCornerShape(15.dp))
                                            .background(Color(0xFF365C49)),
                                        contentAlignment = Alignment.Center
                                    ) {
                                        KeelMark()
                                    }
                                    Spacer(Modifier.width(10.dp))
                                    Text("A DIFFERENT KIND OF PRIVATE", color = Color(0xFFDCE9DF), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.15.sp)
                                }
                                Text(
                                    "Your conversations.\nWith room to continue.",
                                    color = Color(0xFFF7F4EC),
                                    fontFamily = FontFamily.Serif,
                                    fontSize = 34.sp,
                                    lineHeight = 39.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    letterSpacing = (-0.5).sp
                                )
                                Text(
                                    "A quieter place for the people, ideas and files you want to keep close.",
                                    color = Color(0xFFCAD6CD),
                                    fontSize = 14.sp,
                                    lineHeight = 21.sp
                                )
                                Canvas(modifier = Modifier.fillMaxWidth().height(54.dp)) {
                                    val y = size.height / 2f
                                    val nodes = listOf(0.08f, 0.34f, 0.62f, 0.91f)
                                    drawLine(
                                        color = Color(0xFF8FA796),
                                        start = androidx.compose.ui.geometry.Offset(size.width * nodes.first(), y),
                                        end = androidx.compose.ui.geometry.Offset(size.width * nodes.last(), y),
                                        strokeWidth = 1.5.dp.toPx(),
                                        cap = StrokeCap.Round
                                    )
                                    nodes.forEachIndexed { index, x ->
                                        drawCircle(
                                            color = if (index == 0 || index == nodes.lastIndex) Color(0xFFC7A574) else Color(0xFFB9CDBE),
                                            radius = if (index == 1 || index == 2) 4.dp.toPx() else 6.dp.toPx(),
                                            center = androidx.compose.ui.geometry.Offset(size.width * x, y)
                                        )
                                    }
                                }
                            }
                        }

                        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                KeelIcon("shield", Forest, 20.dp)
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text("Privacy without the noise", color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                                    Text("Clear controls. No fake trust signals.", color = Muted, fontSize = 12.sp)
                                }
                            }
                            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(10.dp)) {
                                KeelIcon("devices", Forest, 20.dp)
                                Column(verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                    Text("Designed for continuity", color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                                    Text("A future where changing devices does not mean losing your life in KEEL.", color = Muted, fontSize = 12.sp, lineHeight = 17.sp)
                                }
                            }
                        }

                        Button(
                            onClick = { step = 1 },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = ForestDeep)
                        ) {
                            Text("PREVIEW ACCOUNT SETUP", fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
                        }
                        TextButton(
                            onClick = onExplore,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
                        ) {
                            Text("Explore KEEL first", color = Forest, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                        }
                        Text(
                            "Design preview only · no account is created and no data leaves this device.",
                            color = Muted,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth()
                        )
                    }

                    1 -> {
                        PageHeading(
                            "YOUR IDENTITY",
                            "One account. Two ways in.",
                            "A linked phone can be a second sign-in route. People cannot find you by phone unless you enable discovery."
                        )
                        Surface(
                            color = SurfaceWhite,
                            shape = RoundedCornerShape(19.dp),
                            border = androidx.compose.foundation.BorderStroke(0.8.dp, Line),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(
                                modifier = Modifier.padding(18.dp),
                                verticalArrangement = Arrangement.spacedBy(13.dp)
                            ) {
                                Text("KEEL USERNAME", color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.0.sp)
                                OutlinedTextField(
                                    value = username,
                                    onValueChange = { username = it.take(32) },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    label = { Text("Choose a username") },
                                    leadingIcon = { Text("@", color = Muted, fontWeight = FontWeight.SemiBold) },
                                    supportingText = {
                                        Text(
                                            if (attemptedContinue && !usernameValid) "Use 3–24 letters, numbers, dots or underscores; start with a letter."
                                            else "This is your public KEEL handle.",
                                            color = if (attemptedContinue && !usernameValid) Clay else Muted
                                        )
                                    },
                                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = TextFieldDefaults.colors(
                                        focusedContainerColor = CanvasBg,
                                        unfocusedContainerColor = CanvasBg,
                                        focusedIndicatorColor = Forest,
                                        unfocusedIndicatorColor = Line
                                    )
                                )

                                Text("PHONE NUMBER · OPTIONAL", color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.0.sp)
                                OutlinedTextField(
                                    value = phone,
                                    onValueChange = {
                                        val nextPhone = it.filter { char -> char.isDigit() || char == '+' }.take(20)
                                        allowPhoneDiscovery = shouldRetainKeelPhoneDiscoveryConsent(
                                            previousPhone = phone,
                                            nextPhone = nextPhone,
                                            currentlyAllowed = allowPhoneDiscovery
                                        )
                                        phone = nextPhone
                                    },
                                    modifier = Modifier.fillMaxWidth(),
                                    singleLine = true,
                                    label = { Text("International format, e.g. +8801…") },
                                    supportingText = {
                                        Text(
                                            when {
                                                attemptedContinue && !phoneValid -> "Use international format, such as +8801712345678."
                                                else -> "Linking a phone does not make it visible to other people."
                                            },
                                            color = if (attemptedContinue && !phoneValid) Clay else Muted
                                        )
                                    },
                                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                    shape = RoundedCornerShape(12.dp),
                                    colors = TextFieldDefaults.colors(
                                        focusedContainerColor = CanvasBg,
                                        unfocusedContainerColor = CanvasBg,
                                        focusedIndicatorColor = Forest,
                                        unfocusedIndicatorColor = Line
                                    )
                                )

                                HorizontalDivider(color = Line, thickness = 0.7.dp)
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                                        Text("Allow phone discovery", color = Ink, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                        Text(
                                            "Let people find you by phone number. Off by default.",
                                            color = Muted,
                                            fontSize = 11.sp,
                                            lineHeight = 16.sp
                                        )
                                    }
                                    Switch(
                                        checked = allowPhoneDiscovery,
                                        onCheckedChange = { allowPhoneDiscovery = it },
                                        enabled = phoneValid && phone.isNotBlank()
                                    )
                                }
                            }
                        }

                        Surface(
                            color = Sand,
                            shape = RoundedCornerShape(13.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                "Use sample details only. This preview checks formatting on this device; it does not reserve usernames, send an OTP, create an account or save these values.",
                                color = Ink,
                                fontSize = 12.sp,
                                lineHeight = 18.sp,
                                modifier = Modifier.padding(14.dp)
                            )
                        }

                        Button(
                            onClick = {
                                attemptedContinue = true
                                if (canContinue) step = 2
                            },
                            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = ForestDeep)
                        ) {
                            Text("REVIEW PREVIEW", fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
                        }
                        TextButton(onClick = onExplore, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                            Text("Skip and explore KEEL", color = Forest)
                        }
                    }

                    else -> {
                        PageHeading(
                            "IDENTITY PREVIEW",
                            "You stay in control.",
                            "Here is how your sample account identity would be presented."
                        )
                        Surface(
                            color = ForestDeep,
                            shape = RoundedCornerShape(19.dp),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                                Text("KEEL IDENTITY", color = Color(0xFFDCE9DF), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.0.sp)
                                Text("@$normalizedUsername", color = Color(0xFFF7F4EC), fontFamily = FontFamily.Serif, fontSize = 26.sp, fontWeight = FontWeight.SemiBold)
                                OnboardingInfoLine("Phone", maskKeelPhone(phone))
                                OnboardingInfoLine("Phone discovery", if (allowPhoneDiscovery && phone.isNotBlank()) "On" else "Off")
                                Text("PREVIEW ONLY · NOT REGISTERED", color = Color(0xFFCAD6CD), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
                            }
                        }

                        Surface(
                            color = SurfaceWhite,
                            shape = RoundedCornerShape(16.dp),
                            border = androidx.compose.foundation.BorderStroke(0.8.dp, Line),
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                    KeelIcon("key", Forest, 18.dp)
                                    Text("Why is recovery separate?", color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                                }
                                Text(
                                    "Your username or phone helps you identify and sign in to an account. A recovery key is a separate protection intended to help restore access to encrypted data if you lose a device. One does not replace the other.",
                                    color = Muted,
                                    fontSize = 12.sp,
                                    lineHeight = 18.sp
                                )
                                Text(
                                    "The real recovery flow belongs to Milestone 08. This preview does not create or store a recovery key.",
                                    color = Clay,
                                    fontSize = 11.sp,
                                    lineHeight = 16.sp
                                )
                            }
                        }

                        Button(
                            onClick = onExplore,
                            modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp),
                            shape = RoundedCornerShape(14.dp),
                            colors = ButtonDefaults.buttonColors(containerColor = ForestDeep)
                        ) {
                            Text("ENTER KEEL PREVIEW", fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
                        }
                        TextButton(onClick = { step = 1 }, modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                            Text("Edit sample identity", color = Forest)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun OnboardingInfoLine(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(7.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(label, color = Color(0xFFCAD6CD), fontSize = 12.sp, modifier = Modifier.weight(1f))
            Text(value, color = Color(0xFFF7F4EC), fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
        }
        HorizontalDivider(color = Color(0xFF466052), thickness = 0.65.dp)
    }
}

@Composable
private fun AccountScreen(onFeature: (String) -> Unit, onAccountSetup: () -> Unit) {
    val context = LocalContext.current
    var deviceId by remember { mutableStateOf("Preparing local identity…") }
    var identityKeyStatus by remember { mutableStateOf("Checking Android Keystore…") }
    var signingKeyStatus by remember { mutableStateOf("Checking Android Keystore…") }
    var deviceIdentityError by remember { mutableStateOf<String?>(null) }

    LaunchedEffect(context) {
        try {
            val localStatus = withContext(Dispatchers.IO) {
                val manager = DeviceKeyManager(context.applicationContext)
                val id = manager.getOrCreateDeviceId()
                manager.identityPublicKeyBase64Url()
                manager.signingPublicKeyBase64Url()
                Triple(id, manager.identityKeyStorage().name, manager.signingKeyStorage().name)
            }
            deviceId = localStatus.first
            identityKeyStatus = localStatus.second.replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() }
            signingKeyStatus = localStatus.third.replace('_', ' ').lowercase().replaceFirstChar { it.uppercase() }
        } catch (failure: Exception) {
            deviceIdentityError = failure.message ?: "Local device identity is unavailable."
            identityKeyStatus = "Unavailable"
            signingKeyStatus = "Unavailable"
        }
    }

    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp).padding(top = 20.dp, bottom = 25.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)
    ) {
        KeelWordmark()
        PageHeading("Identity & control", "Your KEEL identity", "Your account, devices and privacy controls belong in one clear place.")

        Surface(color = ForestDeep, shape = RoundedCornerShape(19.dp), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("ACCOUNT STATUS", color = Color(0xFFDCE9DF), fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                    Spacer(Modifier.weight(1f))
                    Surface(color = Color(0xFF365C49), shape = CircleShape) {
                        Text("NOT CONNECTED", color = Color(0xFFF7F4EC), fontSize = 10.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 5.dp))
                    }
                }
                Text("A private identity. Not just a number.", color = Color(0xFFF7F4EC), fontFamily = FontFamily.Serif, fontSize = 22.sp, lineHeight = 27.sp, fontWeight = FontWeight.SemiBold)
                Text("Username and phone sign-in will be available through the real account flow. This preview does not create or register an account.", color = Color(0xFFCAD6CD), fontSize = 12.sp, lineHeight = 18.sp)
                Button(
                    onClick = onAccountSetup,
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFF7F4EC), contentColor = ForestDeep)
                ) {
                    Text("EXPLORE ACCOUNT SETUP", fontSize = 11.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.55.sp)
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Text("SECURITY & PRIVACY", color = Ink, fontSize = 13.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.9.sp)
            SettingsRow("shield", "Security center", "Device trust and key verification") {
                onFeature("The Security Center will show verified devices, key changes, sessions and security events. Those account-backed records are not connected yet.")
            }
            SettingsRow("devices", "Linked devices", "Review and remove trusted devices") {
                onFeature("Linked-device management will be connected to the backend and cryptographic membership controls. No device is linked in this preview.")
            }
            SettingsRow("key", "Recovery kit", "Planned for Milestone 08 · not active yet") {
                onFeature("KEEL's Recovery Kit is planned for Milestone 08. Do not use this preview as your only account recovery method.")
            }
            SettingsRow("sliders", "Privacy settings", "Discovery, permissions and visibility") {
                onFeature("Privacy preferences will be account-backed and enforceable. This screen is a design preview.")
            }
        }

        Surface(color = SurfaceWhite, shape = RoundedCornerShape(16.dp), border = androidx.compose.foundation.BorderStroke(0.8.dp, Line), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(11.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    KeelMarkInBadge()
                    Text("THIS DEVICE", color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.0.sp)
                }
                InfoLine("Local device ID", if (deviceId.length > 12) deviceId.take(8) + "…" + deviceId.takeLast(4) else deviceId)
                InfoLine("Device identity key", identityKeyStatus)
                InfoLine("Device signing key", signingKeyStatus)
                InfoLine("Server registration", "Not connected")
                if (deviceIdentityError != null) {
                    Text(deviceIdentityError!!, color = Clay, fontSize = 11.sp, lineHeight = 16.sp)
                }
            }
        }
        PreviewNotice()
    }
}

@Composable
private fun KeelMarkInBadge() {
    val markForest = Forest
    Box(modifier = Modifier.size(31.dp).clip(RoundedCornerShape(9.dp)).background(ForestSoft), contentAlignment = Alignment.Center) {
        Canvas(modifier = Modifier.size(17.dp)) {
            val w = size.width
            val h = size.height
            val sw = w * 0.12f
            drawLine(markForest, androidx.compose.ui.geometry.Offset(w * 0.22f, h * 0.14f), androidx.compose.ui.geometry.Offset(w * 0.22f, h * 0.86f), sw)
            drawLine(markForest, androidx.compose.ui.geometry.Offset(w * 0.27f, h * 0.5f), androidx.compose.ui.geometry.Offset(w * 0.78f, h * 0.16f), sw)
            drawLine(markForest, androidx.compose.ui.geometry.Offset(w * 0.27f, h * 0.5f), androidx.compose.ui.geometry.Offset(w * 0.78f, h * 0.84f), sw)
        }
    }
}

@Composable
private fun SettingsRow(icon: String, title: String, subtitle: String, onClick: () -> Unit) {
    Surface(
        color = SurfaceWhite,
        shape = RoundedCornerShape(13.dp),
        border = androidx.compose.foundation.BorderStroke(0.75.dp, Line),
        modifier = Modifier.fillMaxWidth().clip(RoundedCornerShape(13.dp)).clickable(role = Role.Button, onClickLabel = "Open $title", onClick = onClick)
    ) {
        Row(modifier = Modifier.padding(horizontal = 13.dp, vertical = 13.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Box(modifier = Modifier.size(36.dp).clip(RoundedCornerShape(11.dp)).background(ForestSoft), contentAlignment = Alignment.Center) {
                KeelIcon(icon, Forest, 18.dp)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                Text(title, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text(subtitle, color = Muted, fontSize = 12.sp)
            }
            KeelIcon("chevron", Muted, 16.dp)
        }
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.Top) {
            Text(label, color = Muted, fontSize = 11.sp, modifier = Modifier.weight(0.8f))
            Text(value, color = Ink, fontSize = 11.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1.2f))
        }
        HorizontalDivider(color = Line, thickness = 0.65.dp)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun WideChatEmptyState() {
    Column(
        modifier = Modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center
    ) {
        Box(
            modifier = Modifier.size(76.dp).clip(RoundedCornerShape(24.dp)).background(ForestDeep),
            contentAlignment = Alignment.Center
        ) {
            KeelMark()
        }
        Spacer(Modifier.height(22.dp))
        Text("A quieter kind of connection.", color = Ink, fontFamily = FontFamily.Serif, fontSize = 25.sp, fontWeight = FontWeight.SemiBold, textAlign = TextAlign.Center)
        Spacer(Modifier.height(7.dp))
        Text("Choose a conversation to bring it into view. Your private circle stays here, side by side.", color = Muted, fontSize = 14.sp, lineHeight = 21.sp, textAlign = TextAlign.Center)
        Spacer(Modifier.height(18.dp))
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(7.dp)) {
            repeat(3) { index ->
                Box(
                    modifier = Modifier.size(if (index == 1) 7.dp else 5.dp)
                        .clip(CircleShape).background(if (index == 1) Forest else Sage)
                )
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun ChatPreviewScreen(
    conversation: Conversation,
    onBack: () -> Unit,
    onFeature: (String) -> Unit,
    showBackButton: Boolean = true
) {
    val messages = remember(conversation.id) {
        mutableStateListOf(
            PreviewMessage("The new workspace should feel more like a calm desk than another inbox.", "9:38", false),
            PreviewMessage("Agreed. Keep the hierarchy clear and the controls quiet.", "9:39", true),
            PreviewMessage("I will send the updated direction in a moment.", "9:41", false)
        )
    }
    var draft by remember(conversation.id) { mutableStateOf("") }
    var showAttachNotice by remember { mutableStateOf(false) }
    val focusManager = LocalFocusManager.current
    val messageScrollState = rememberScrollState()

    LaunchedEffect(messages.size) {
        messageScrollState.animateScrollTo(messageScrollState.maxValue)
    }

    Column(
        modifier = Modifier.fillMaxSize().background(ChatCanvas)
    ) {
        Surface(color = SurfaceWhite, shadowElevation = 1.dp) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(10.dp)
            ) {
                if (showBackButton) HeaderAction("back", "Back to chats", onBack)
                Avatar(conversation.initials, conversation.tint, 39.dp, conversation.verified)
                Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                    Text(conversation.name, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1)
                    Text(if (conversation.group) conversation.handle + " · SAMPLE GROUP" else conversation.handle + " · SAMPLE CONTACT", color = Muted, fontSize = 10.sp, letterSpacing = 0.2.sp)
                }
                HeaderAction("phone", "Voice call preview", onClick = {
                    onFeature("Voice and video calls are not connected in this build.")
                })
                HeaderAction("more", "Conversation options", onClick = {
                    onFeature("Conversation details, trusted-device verification and safety controls will be connected with the real account and messaging services.")
                })
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 13.dp, vertical = 9.dp)
                .clip(RoundedCornerShape(9.dp)).background(Sand).padding(horizontal = 10.dp, vertical = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp)
        ) {
            KeelIcon("info", Clay, 14.dp)
            Text("PREVIEW THREAD  ·  NOT END-TO-END ENCRYPTED", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.45.sp)
        }

        Column(
            modifier = Modifier.weight(1f).fillMaxWidth().verticalScroll(messageScrollState).padding(horizontal = 14.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("TODAY", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
            messages.forEach { message ->
                MessageBubble(message)
            }
            Text("Messages shown here are local preview content. Nothing has been sent.", color = Muted, fontSize = 11.sp, lineHeight = 15.sp, textAlign = TextAlign.Center, modifier = Modifier.fillMaxWidth().padding(vertical = 5.dp))
        }

        Surface(color = SurfaceWhite, shadowElevation = 2.dp) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 11.dp, vertical = 9.dp),
                verticalAlignment = Alignment.Bottom,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                HeaderAction("plus", "Attachment options", onClick = { showAttachNotice = true })
                OutlinedTextField(
                    value = draft,
                    onValueChange = { draft = it.take(4000) },
                    modifier = Modifier.weight(1f),
                    label = { Text("Message", fontSize = 10.sp) },
                    placeholder = { Text("Write a message", fontSize = 12.sp, color = Muted) },
                    shape = RoundedCornerShape(20.dp),
                    maxLines = 4,
                    keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                    keyboardActions = KeyboardActions(onSend = {
                        if (draft.isNotBlank()) {
                            messages.add(PreviewMessage(draft.trim(), "Now", true))
                            draft = ""
                            focusManager.clearFocus()
                        }
                    }),
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = CanvasBg,
                        unfocusedContainerColor = CanvasBg,
                        focusedIndicatorColor = Forest,
                        unfocusedIndicatorColor = Color.Transparent,
                        focusedTextColor = Ink,
                        unfocusedTextColor = Ink,
                        cursorColor = Forest
                    )
                )
                HeaderAction(if (draft.isBlank()) "mic" else "send", if (draft.isBlank()) "Voice message preview" else "Add local preview message", onClick = {
                    if (draft.isBlank()) {
                        onFeature("Voice-message recording will be connected after the real message transport and media pipeline are ready.")
                    } else {
                        messages.add(PreviewMessage(draft.trim(), "Now", true))
                        draft = ""
                        focusManager.clearFocus()
                    }
                })
            }
        }
    }

    if (showAttachNotice) {
        ModalBottomSheet(
            onDismissRequest = { showAttachNotice = false },
            containerColor = SurfaceWhite,
            contentColor = Ink,
            scrimColor = Ink.copy(alpha = 0.48f)
        ) {
            Column(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 22.dp).padding(bottom = 26.dp),
                verticalArrangement = Arrangement.spacedBy(11.dp)
            ) {
                Text("Share something", color = Ink, fontFamily = FontFamily.Serif, fontSize = 24.sp, fontWeight = FontWeight.SemiBold)
                Text("Choose what you want to add to this conversation.", color = Muted, fontSize = 13.sp, lineHeight = 18.sp)
                AttachmentOption("camera", "Photos & videos") {
                    showAttachNotice = false
                    onFeature("Photo and video sharing will use the encrypted media pipeline. It is not connected in this preview.")
                }
                AttachmentOption("document", "Document") {
                    showAttachNotice = false
                    onFeature("Document upload and long-term archive are not connected yet. The encrypted Cloud Archive is planned for Milestone 09.")
                }
                AttachmentOption("camera", "Camera") {
                    showAttachNotice = false
                    onFeature("Camera capture and secure media sending are not connected in this preview.")
                }
                AttachmentOption("location", "Location") {
                    showAttachNotice = false
                    onFeature("Location sharing is not connected in this preview.")
                }
                Text("Preview only · nothing is uploaded or shared.", color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
            }
        }
    }
}

@Composable
private fun AttachmentOption(icon: String, label: String, onClick: () -> Unit) {
    Row(
        modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp)
            .clip(RoundedCornerShape(14.dp)).clickable(role = Role.Button, onClickLabel = label, onClick = onClick)
            .padding(horizontal = 7.dp, vertical = 7.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(modifier = Modifier.size(38.dp).clip(RoundedCornerShape(12.dp)).background(ForestSoft), contentAlignment = Alignment.Center) {
            KeelIcon(icon, Forest, 19.dp)
        }
        Text(label, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.Medium)
        Spacer(Modifier.weight(1f))
        KeelIcon("chevron", Muted, 16.dp)
    }
}

@Composable
private fun MessageBubble(message: PreviewMessage) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = if (message.outgoing) Arrangement.End else Arrangement.Start
    ) {
        Surface(
            color = if (message.outgoing) OutgoingBubble else SurfaceWhite,
            shape = RoundedCornerShape(
                topStart = 15.dp,
                topEnd = 15.dp,
                bottomEnd = if (message.outgoing) 5.dp else 15.dp,
                bottomStart = if (message.outgoing) 15.dp else 5.dp
            ),
            border = if (message.outgoing) null else androidx.compose.foundation.BorderStroke(0.55.dp, Line),
            modifier = Modifier.fillMaxWidth(0.84f)
        ) {
            Column(modifier = Modifier.padding(horizontal = 12.dp, vertical = 9.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(message.body, color = Ink, fontSize = 14.sp, lineHeight = 21.sp)
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.End, modifier = Modifier.fillMaxWidth()) {
                    Text(message.time, color = Muted, fontSize = 10.sp)
                    if (message.outgoing) {
                        Spacer(Modifier.width(6.dp))
                        Text("LOCAL", color = Forest, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.45.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun KeelIcon(name: String, tint: Color, size: Dp) {
    Canvas(modifier = Modifier.size(size)) {
        val w = this.size.width
        val h = this.size.height
        val stroke = Stroke(width = w * 0.085f, cap = StrokeCap.Round)
        fun point(x: Float, y: Float) = androidx.compose.ui.geometry.Offset(w * x, h * y)
        when (name) {
            "chat" -> {
                drawRoundRect(tint, topLeft = point(0.12f, 0.14f), size = androidx.compose.ui.geometry.Size(w * 0.76f, h * 0.62f), cornerRadius = androidx.compose.ui.geometry.CornerRadius(w * 0.16f), style = stroke)
                val tail = Path().apply { moveTo(w * 0.31f, h * 0.75f); lineTo(w * 0.24f, h * 0.9f); lineTo(w * 0.49f, h * 0.76f) }
                drawPath(tail, tint, style = stroke)
                drawCircle(tint, w * 0.045f, point(0.34f, 0.45f))
                drawCircle(tint, w * 0.045f, point(0.5f, 0.45f))
                drawCircle(tint, w * 0.045f, point(0.66f, 0.45f))
            }
            "spaces" -> {
                drawRoundRect(tint, point(0.12f, 0.13f), androidx.compose.ui.geometry.Size(w * 0.48f, h * 0.56f), androidx.compose.ui.geometry.CornerRadius(w * 0.08f), style = stroke)
                drawRoundRect(tint, point(0.39f, 0.31f), androidx.compose.ui.geometry.Size(w * 0.49f, h * 0.56f), androidx.compose.ui.geometry.CornerRadius(w * 0.08f), style = stroke)
            }
            "vault", "lock" -> {
                drawRoundRect(tint, point(0.18f, 0.42f), androidx.compose.ui.geometry.Size(w * 0.64f, h * 0.45f), androidx.compose.ui.geometry.CornerRadius(w * 0.08f), style = stroke)
                drawArc(tint, 180f, 180f, false, topLeft = point(0.29f, 0.12f), size = androidx.compose.ui.geometry.Size(w * 0.42f, h * 0.55f), style = stroke)
                drawCircle(tint, w * 0.045f, point(0.5f, 0.62f))
            }
            "profile" -> {
                drawCircle(tint, w * 0.18f, point(0.5f, 0.32f), style = stroke)
                drawArc(tint, 205f, 130f, false, topLeft = point(0.13f, 0.42f), size = androidx.compose.ui.geometry.Size(w * 0.74f, h * 0.55f), style = stroke)
            }
            "search" -> {
                drawCircle(tint, w * 0.29f, point(0.42f, 0.42f), style = stroke)
                drawLine(tint, point(0.63f, 0.63f), point(0.88f, 0.88f), stroke.width, cap = StrokeCap.Round)
            }
            "plus" -> {
                drawLine(tint, point(0.5f, 0.18f), point(0.5f, 0.82f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.18f, 0.5f), point(0.82f, 0.5f), stroke.width, cap = StrokeCap.Round)
            }
            "back" -> {
                drawLine(tint, point(0.72f, 0.5f), point(0.22f, 0.5f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.22f, 0.5f), point(0.48f, 0.23f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.22f, 0.5f), point(0.48f, 0.77f), stroke.width, cap = StrokeCap.Round)
            }
            "chevron" -> {
                drawLine(tint, point(0.35f, 0.2f), point(0.65f, 0.5f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.65f, 0.5f), point(0.35f, 0.8f), stroke.width, cap = StrokeCap.Round)
            }
            "more" -> {
                drawCircle(tint, w * 0.07f, point(0.22f, 0.5f))
                drawCircle(tint, w * 0.07f, point(0.5f, 0.5f))
                drawCircle(tint, w * 0.07f, point(0.78f, 0.5f))
            }
            "pin" -> {
                drawLine(tint, point(0.34f, 0.18f), point(0.66f, 0.18f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.42f, 0.2f), point(0.4f, 0.55f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.58f, 0.2f), point(0.6f, 0.55f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.32f, 0.56f), point(0.68f, 0.56f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.5f, 0.56f), point(0.5f, 0.9f), stroke.width, cap = StrokeCap.Round)
            }
            "shield" -> {
                val shield = Path().apply {
                    moveTo(w * 0.5f, h * 0.1f); lineTo(w * 0.84f, h * 0.23f); lineTo(w * 0.8f, h * 0.6f)
                    quadraticTo(w * 0.73f, h * 0.8f, w * 0.5f, h * 0.91f)
                    quadraticTo(w * 0.27f, h * 0.8f, w * 0.2f, h * 0.6f)
                    lineTo(w * 0.16f, h * 0.23f); close()
                }
                drawPath(shield, tint, style = stroke)
                drawLine(tint, point(0.34f, 0.5f), point(0.46f, 0.63f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.46f, 0.63f), point(0.68f, 0.37f), stroke.width, cap = StrokeCap.Round)
            }
            "info" -> {
                drawCircle(tint, w * 0.39f, point(0.5f, 0.5f), style = stroke)
                drawCircle(tint, w * 0.045f, point(0.5f, 0.33f))
                drawLine(tint, point(0.5f, 0.47f), point(0.5f, 0.69f), stroke.width, cap = StrokeCap.Round)
            }
            "phone" -> {
                val phonePath = Path().apply {
                    moveTo(w * 0.3f, h * 0.16f)
                    quadraticTo(w * 0.2f, h * 0.12f, w * 0.17f, h * 0.28f)
                    quadraticTo(w * 0.25f, h * 0.68f, w * 0.7f, h * 0.84f)
                    quadraticTo(w * 0.86f, h * 0.82f, w * 0.82f, h * 0.68f)
                    lineTo(w * 0.64f, h * 0.56f)
                    lineTo(w * 0.53f, h * 0.66f)
                    quadraticTo(w * 0.34f, h * 0.57f, w * 0.29f, h * 0.38f)
                    lineTo(w * 0.4f, h * 0.27f)
                    close()
                }
                drawPath(phonePath, tint, style = stroke)
            }
            "mic" -> {
                drawRoundRect(tint, point(0.37f, 0.1f), androidx.compose.ui.geometry.Size(w * 0.26f, h * 0.55f), androidx.compose.ui.geometry.CornerRadius(w * 0.13f), style = stroke)
                drawArc(tint, 0f, 180f, false, topLeft = point(0.2f, 0.31f), size = androidx.compose.ui.geometry.Size(w * 0.6f, h * 0.54f), style = stroke)
                drawLine(tint, point(0.5f, 0.84f), point(0.5f, 0.94f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.35f, 0.94f), point(0.65f, 0.94f), stroke.width, cap = StrokeCap.Round)
            }
            "send" -> {
                val arrow = Path().apply {
                    moveTo(w * 0.12f, h * 0.12f); lineTo(w * 0.91f, h * 0.5f); lineTo(w * 0.12f, h * 0.88f)
                    lineTo(w * 0.28f, h * 0.54f); lineTo(w * 0.63f, h * 0.5f); lineTo(w * 0.28f, h * 0.46f); close()
                }
                drawPath(arrow, tint)
            }
            "document", "note" -> {
                drawRoundRect(tint, point(0.2f, 0.1f), androidx.compose.ui.geometry.Size(w * 0.6f, h * 0.8f), androidx.compose.ui.geometry.CornerRadius(w * 0.07f), style = stroke)
                drawLine(tint, point(0.34f, 0.4f), point(0.66f, 0.4f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.34f, 0.56f), point(0.66f, 0.56f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.34f, 0.72f), point(0.58f, 0.72f), stroke.width, cap = StrokeCap.Round)
            }
            "camera" -> {
                drawRoundRect(tint, point(0.1f, 0.27f), androidx.compose.ui.geometry.Size(w * 0.8f, h * 0.56f), androidx.compose.ui.geometry.CornerRadius(w * 0.09f), style = stroke)
                drawCircle(tint, w * 0.16f, point(0.5f, 0.55f), style = stroke)
                drawRoundRect(tint, point(0.29f, 0.16f), androidx.compose.ui.geometry.Size(w * 0.23f, h * 0.12f), androidx.compose.ui.geometry.CornerRadius(w * 0.04f), style = stroke)
            }
            "devices" -> {
                drawRoundRect(tint, point(0.13f, 0.12f), androidx.compose.ui.geometry.Size(w * 0.48f, h * 0.68f), androidx.compose.ui.geometry.CornerRadius(w * 0.06f), style = stroke)
                drawRoundRect(tint, point(0.55f, 0.28f), androidx.compose.ui.geometry.Size(w * 0.32f, h * 0.58f), androidx.compose.ui.geometry.CornerRadius(w * 0.06f), style = stroke)
            }
            "key" -> {
                drawCircle(tint, w * 0.21f, point(0.32f, 0.42f), style = stroke)
                drawLine(tint, point(0.49f, 0.56f), point(0.86f, 0.84f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.69f, 0.7f), point(0.78f, 0.61f), stroke.width, cap = StrokeCap.Round)
            }
            "sliders" -> {
                drawLine(tint, point(0.15f, 0.28f), point(0.85f, 0.28f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.15f, 0.5f), point(0.85f, 0.5f), stroke.width, cap = StrokeCap.Round)
                drawLine(tint, point(0.15f, 0.72f), point(0.85f, 0.72f), stroke.width, cap = StrokeCap.Round)
                drawCircle(tint, w * 0.11f, point(0.38f, 0.28f))
                drawCircle(tint, w * 0.11f, point(0.68f, 0.5f))
                drawCircle(tint, w * 0.11f, point(0.49f, 0.72f))
            }
            "location" -> {
                drawCircle(tint, w * 0.31f, point(0.5f, 0.4f), style = stroke)
                val pin = Path().apply { moveTo(w * 0.22f, h * 0.57f); lineTo(w * 0.5f, h * 0.91f); lineTo(w * 0.78f, h * 0.57f) }
                drawPath(pin, tint, style = stroke)
            }
            else -> {
                drawCircle(tint, w * 0.3f, point(0.5f, 0.5f), style = stroke)
            }
        }
    }
}
