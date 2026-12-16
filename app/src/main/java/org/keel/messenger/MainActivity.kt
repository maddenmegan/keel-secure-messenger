package org.keel.messenger

import android.app.Activity
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationBarItemDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.TextButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextFieldDefaults
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Paper = Color(0xFFF4F2EC)
private val SurfaceWhite = Color(0xFFFCFBF8)
private val Ink = Color(0xFF171A1F)
private val Muted = Color(0xFF777B80)
private val Line = Color(0xFFE2E0D9)
private val Blue = Color(0xFF3857D6)
private val BlueSoft = Color(0xFFE8ECFC)
private val Green = Color(0xFF347A62)
private val Coral = Color(0xFFC56A52)
private val Gold = Color(0xFFB48A3C)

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

private enum class Tab(val label: String, val glyph: String) {
    INBOX("Inbox", "≋"),
    SPACES("Spaces", "◫"),
    VAULT("Vault", "▤"),
    YOU("You", "◉")
}

private data class Conversation(
    val name: String,
    val handle: String,
    val preview: String,
    val time: String,
    val initials: String,
    val tint: Color,
    val unread: Int = 0,
    val verified: Boolean = false
)

private val demoConversations = listOf(
    Conversation("Nadia Rahman", "@nadia.r", "The final layout feels much calmer now.", "9:41", "NR", Color(0xFFE9DCCB), 2, true),
    Conversation("Studio North", "3 members", "You: Sent the reference board.", "Yesterday", "SN", Color(0xFFDCE5DD), 0, true),
    Conversation("Imran Hossain", "@imran.h", "Voice note · 0:18", "Mon", "IH", Color(0xFFE8DCEB)),
    Conversation("Field Notes", "5 members", "Maliha: Added two new sources.", "Sun", "FN", Color(0xFFE9E4D1), 0, true)
)

@Composable
private fun KeelTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = lightColorScheme(
            primary = Blue,
            onPrimary = Color.White,
            background = Paper,
            onBackground = Ink,
            surface = SurfaceWhite,
            onSurface = Ink,
            surfaceVariant = BlueSoft,
            onSurfaceVariant = Muted,
            outline = Line
        ),
        content = content
    )
}

@Composable
private fun KeelRoot() {
    var selectedTab by remember { mutableStateOf(Tab.INBOX) }
    var activeConversation by remember { mutableStateOf<Conversation?>(null) }
    val activity = LocalContext.current as? Activity

    // Prevent screenshots and recent-task thumbnails while decrypted vault notes are visible.
    DisposableEffect(selectedTab, activeConversation, activity) {
        val protectWindow = selectedTab == Tab.VAULT && activeConversation == null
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

    Surface(modifier = Modifier.fillMaxSize(), color = Paper) {
        if (activeConversation != null) {
            ChatPreviewScreen(
                conversation = activeConversation!!,
                onBack = { activeConversation = null }
            )
        } else {
            Scaffold(
                containerColor = Paper,
                contentWindowInsets = WindowInsets(0, 0, 0, 0),
                bottomBar = {
                    NavigationBar(
                        containerColor = SurfaceWhite,
                        tonalElevation = 0.dp,
                        modifier = Modifier.border(width = 0.5.dp, color = Line)
                    ) {
                        Tab.entries.forEach { tab ->
                            NavigationBarItem(
                                selected = selectedTab == tab,
                                onClick = { selectedTab = tab },
                                icon = {
                                    Text(
                                        text = tab.glyph,
                                        fontSize = 20.sp,
                                        fontWeight = FontWeight.Medium
                                    )
                                },
                                label = {
                                    Text(text = tab.label, fontSize = 10.sp, letterSpacing = 0.2.sp)
                                },
                                colors = NavigationBarItemDefaults.colors(
                                    selectedIconColor = Blue,
                                    selectedTextColor = Blue,
                                    indicatorColor = BlueSoft,
                                    unselectedIconColor = Muted,
                                    unselectedTextColor = Muted
                                )
                            )
                        }
                    }
                }
            ) { padding ->
                Box(modifier = Modifier.padding(padding)) {
                    when (selectedTab) {
                        Tab.INBOX -> InboxScreen(onConversationClick = { activeConversation = it })
                        Tab.SPACES -> SpacesScreen()
                        Tab.VAULT -> VaultScreen()
                        Tab.YOU -> AccountScreen()
                    }
                }
            }
        }
    }
}

@Composable
private fun PreviewStrip() {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(Color(0xFFECE9E1))
            .padding(horizontal = 11.dp, vertical = 9.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(
            modifier = Modifier
                .size(7.dp)
                .clip(CircleShape)
                .background(Coral)
        )
        Spacer(Modifier.width(8.dp))
        Text(
            "LOCAL PREVIEW  /  NO NETWORK OR ENCRYPTION YET",
            color = Color(0xFF655C52),
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 0.65.sp
        )
    }
}

@Composable
private fun ScreenHeader(kicker: String, title: String, detail: String? = null) {
    Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Text(
            kicker.uppercase(),
            color = Blue,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 1.5.sp
        )
        Text(
            title,
            color = Ink,
            fontSize = 31.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = (-1.05).sp,
            lineHeight = 35.sp
        )
        if (detail != null) {
            Text(detail, color = Muted, fontSize = 13.sp, lineHeight = 19.sp)
        }
    }
}

@Composable
private fun InboxScreen(onConversationClick: (Conversation) -> Unit) {
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 22.dp)
            .padding(top = 17.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(21.dp)
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween, modifier = Modifier.fillMaxWidth()) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Box(modifier = Modifier.size(25.dp).clip(RoundedCornerShape(8.dp)).background(Ink), contentAlignment = Alignment.Center) {
                    Text("k", color = Paper, fontFamily = FontFamily.Serif, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                }
                Text("KEEL", color = Ink, fontSize = 13.sp, fontWeight = FontWeight.Black, letterSpacing = 2.4.sp)
            }
            Text("FIELD TEST  /  001", color = Muted, fontSize = 9.sp, letterSpacing = 0.85.sp, fontWeight = FontWeight.SemiBold)
        }

        PreviewStrip()
        ScreenHeader("Your private network", "Conversations", "A more considered place for the people and work that matter.")

        Row(horizontalArrangement = Arrangement.spacedBy(9.dp), modifier = Modifier.fillMaxWidth()) {
            QuickAction("＋", "New message", Modifier.weight(1f))
            QuickAction("⌗", "Find a person", Modifier.weight(1f))
        }

        Column(verticalArrangement = Arrangement.spacedBy(0.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
                Text("RECENT", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.4.sp)
                Spacer(Modifier.weight(1f))
                Text("4 THREADS", color = Muted, fontSize = 9.sp, letterSpacing = 0.8.sp)
            }
            Spacer(Modifier.height(8.dp))
            demoConversations.forEachIndexed { index, conversation ->
                ConversationRow(conversation = conversation, onClick = { onConversationClick(conversation) })
                if (index != demoConversations.lastIndex) HorizontalDivider(color = Line, thickness = 0.7.dp)
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(11.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("BUILT AROUND TRUST", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.25.sp)
                Spacer(Modifier.weight(1f))
                Text("01 / 03", color = Muted, fontSize = 9.sp)
            }
            Surface(shape = RoundedCornerShape(14.dp), color = SurfaceWhite, border = androidx.compose.foundation.BorderStroke(1.dp, Line), modifier = Modifier.fillMaxWidth()) {
                Row(modifier = Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(13.dp)) {
                    Box(modifier = Modifier.size(39.dp).clip(RoundedCornerShape(12.dp)).background(BlueSoft), contentAlignment = Alignment.Center) {
                        Text("⌁", color = Blue, fontSize = 24.sp)
                    }
                    Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                        Text("Know what is exposed", color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                        Text("A readable privacy ledger for every conversation.", color = Muted, fontSize = 11.sp, lineHeight = 15.sp)
                    }
                    Text("↗", color = Blue, fontSize = 18.sp)
                }
            }
        }
    }
}

@Composable
private fun QuickAction(glyph: String, label: String, modifier: Modifier = Modifier) {
    Surface(
        modifier = modifier,
        color = SurfaceWhite,
        shape = RoundedCornerShape(11.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Line)
    ) {
        Row(modifier = Modifier.padding(horizontal = 12.dp, vertical = 13.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(glyph, color = Blue, fontSize = 19.sp)
            Text(label, color = Ink, fontSize = 11.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
    }
}

@Composable
private fun ConversationRow(conversation: Conversation, onClick: () -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
            .padding(vertical = 14.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Box(modifier = Modifier.size(46.dp).clip(RoundedCornerShape(15.dp)).background(conversation.tint), contentAlignment = Alignment.Center) {
            Text(conversation.initials, color = Ink, fontSize = 12.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.4.sp)
        }
        Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(conversation.name, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (conversation.verified) {
                    Box(modifier = Modifier.size(6.dp).clip(CircleShape).background(Green))
                }
            }
            Text(conversation.preview, color = Muted, fontSize = 11.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }
        Column(horizontalAlignment = Alignment.End, verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(conversation.time, color = Muted, fontSize = 9.sp)
            if (conversation.unread > 0) {
                Box(modifier = Modifier.clip(CircleShape).background(Blue).padding(horizontal = 6.dp, vertical = 2.dp)) {
                    Text(conversation.unread.toString(), color = Color.White, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
    }
}

@Composable
private fun SpacesScreen() {
    Column(
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 22.dp).padding(top = 28.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp)
    ) {
        PreviewStrip()
        ScreenHeader("Beyond the chat", "Spaces", "Small, purposeful rooms where conversations turn into shared work.")
        SpaceCard("01", "Studio North", "A shared place for briefs, files and decisions.", "3 PEOPLE", BlueSoft, Blue)
        SpaceCard("02", "Field Notes", "Collect sources, annotations and references together.", "5 PEOPLE", Color(0xFFE8EDE6), Green)
        SpaceCard("03", "Weekend Plan", "A lightweight plan with tasks, polls and a timeline.", "2 PEOPLE", Color(0xFFF1E7DF), Coral)
        Text("SPACE TOOLS ARE INTERACTION MOCK-UPS. SYNC AND E2EE ARE NOT CONNECTED.", color = Muted, fontSize = 9.sp, letterSpacing = 0.7.sp, lineHeight = 14.sp)
    }
}

@Composable
private fun SpaceCard(number: String, title: String, description: String, memberCount: String, tint: Color, accent: Color) {
    Surface(color = SurfaceWhite, shape = RoundedCornerShape(16.dp), border = androidx.compose.foundation.BorderStroke(1.dp, Line), modifier = Modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(17.dp), verticalArrangement = Arrangement.spacedBy(15.dp)) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(modifier = Modifier.size(36.dp).clip(RoundedCornerShape(11.dp)).background(tint), contentAlignment = Alignment.Center) {
                    Text(number, color = accent, fontSize = 11.sp, fontWeight = FontWeight.Bold)
                }
                Spacer(Modifier.weight(1f))
                Text(memberCount, color = Muted, fontSize = 9.sp, letterSpacing = 0.8.sp, fontWeight = FontWeight.Bold)
            }
            Column(verticalArrangement = Arrangement.spacedBy(5.dp)) {
                Text(title, color = Ink, fontSize = 18.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.3).sp)
                Text(description, color = Muted, fontSize = 12.sp, lineHeight = 17.sp)
            }
            HorizontalDivider(color = Line, thickness = 0.7.dp)
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("OPEN SPACE", color = accent, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.sp)
                Spacer(Modifier.weight(1f))
                Text("↗", color = accent, fontSize = 17.sp)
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
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 22.dp).padding(top = 28.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(17.dp)
    ) {
        PreviewStrip()
        ScreenHeader("Your device, your rules", "Private vault", "Private notes stay on this device by default.")
        Surface(color = Ink, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(19.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("LOCAL ENCRYPTION", color = Color(0xFFB9C4F5), fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
                Text("Your notes are sealed before they reach storage.", color = Paper, fontSize = 20.sp, lineHeight = 26.sp, fontWeight = FontWeight.SemiBold, letterSpacing = (-0.5).sp)
                Text("AES-256-GCM · Android Keystore · No cloud sync", color = Color(0xFFB8BCC2), fontSize = 10.sp, lineHeight = 16.sp)
            }
        }
        Column(verticalArrangement = Arrangement.spacedBy(9.dp)) {
            Text("NEW PRIVATE NOTE", color = Muted, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
            OutlinedTextField(
                value = title,
                onValueChange = { title = it.take(100) },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Title") },
                shape = RoundedCornerShape(11.dp),
                colors = TextFieldDefaults.colors(focusedContainerColor = SurfaceWhite, unfocusedContainerColor = SurfaceWhite, focusedIndicatorColor = Blue, unfocusedIndicatorColor = Line)
            )
            OutlinedTextField(
                value = body,
                onValueChange = { if (it.length <= 100_000) body = it },
                modifier = Modifier.fillMaxWidth().height(132.dp),
                label = { Text("Write something private…") },
                shape = RoundedCornerShape(11.dp),
                colors = TextFieldDefaults.colors(focusedContainerColor = SurfaceWhite, unfocusedContainerColor = SurfaceWhite, focusedIndicatorColor = Blue, unfocusedIndicatorColor = Line)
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
                modifier = Modifier.fillMaxWidth().height(47.dp),
                shape = RoundedCornerShape(10.dp)
            ) {
                Text(if (saving) "SEALING NOTE…" else "SAVE PRIVATE NOTE", fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 0.7.sp)
            }
        }
        if (status != null) {
            Text(status!!, color = if (status!!.contains("saved", ignoreCase = true)) Green else Coral, fontSize = 11.sp, lineHeight = 16.sp)
        }
        HorizontalDivider(color = Line, thickness = 0.7.dp)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("YOUR NOTES", color = Muted, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
            Spacer(Modifier.weight(1f))
            Text("${notes.size} / 100", color = Muted, fontSize = 9.sp)
        }
        if (loading) {
            Text("Opening encrypted vault…", color = Muted, fontSize = 11.sp)
        } else if (notes.isEmpty()) {
            Text("No private notes yet. Your first note will be encrypted before it is written to the app's private storage.", color = Muted, fontSize = 11.sp, lineHeight = 17.sp)
        } else {
            notes.forEach { note ->
                Surface(color = SurfaceWhite, shape = RoundedCornerShape(13.dp), border = androidx.compose.foundation.BorderStroke(1.dp, Line), modifier = Modifier.fillMaxWidth()) {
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
                            }) { Text("Delete", color = Coral, fontSize = 10.sp) }
                        }
                        Text(note.body.ifBlank { "Empty note" }, color = Muted, fontSize = 11.sp, lineHeight = 16.sp, maxLines = 5, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }
        Text("Screenshots are blocked while the vault is open. A separate biometric gate, encrypted recovery and independent security audit are still pending; keep your device protected.", color = Muted, fontSize = 9.sp, lineHeight = 14.sp)
    }
}

@Composable
private fun InfoLine(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Row(verticalAlignment = Alignment.Top) {
            Text(label, color = Muted, fontSize = 11.sp, modifier = Modifier.weight(0.8f))
            Text(value, color = Ink, fontSize = 11.sp, fontWeight = FontWeight.Medium, modifier = Modifier.weight(1.2f))
        }
        HorizontalDivider(color = Line, thickness = 0.7.dp)
    }
}

@Composable
private fun AccountScreen() {
    val context = LocalContext.current
    var selectedMethod by remember { mutableStateOf("Username") }
    var accountInput by remember { mutableStateOf("") }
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
        modifier = Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(horizontal = 22.dp).padding(top = 28.dp, bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(19.dp)
    ) {
        PreviewStrip()
        ScreenHeader("Identity & control", "Your account", "One account. Multiple verified ways to sign in. Your phone number is never your public identity.")
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("SIGN IN WITH", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("Username", "Phone number").forEach { method ->
                    val selected = selectedMethod == method
                    Surface(
                        modifier = Modifier.weight(1f).clickable { selectedMethod = method },
                        color = if (selected) BlueSoft else SurfaceWhite,
                        shape = RoundedCornerShape(10.dp),
                        border = androidx.compose.foundation.BorderStroke(1.dp, if (selected) Blue else Line)
                    ) {
                        Box(modifier = Modifier.padding(vertical = 13.dp), contentAlignment = Alignment.Center) {
                            Text(method, color = if (selected) Blue else Ink, fontSize = 11.sp, fontWeight = FontWeight.SemiBold)
                        }
                    }
                }
            }
        }
        OutlinedTextField(
            value = accountInput,
            onValueChange = { accountInput = it },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            label = { Text(if (selectedMethod == "Username") "Username" else "Phone number") },
            placeholder = { Text(if (selectedMethod == "Username") "your.handle" else "+880 1XXXXXXXXX") },
            shape = RoundedCornerShape(12.dp),
            colors = TextFieldDefaults.colors(
                focusedContainerColor = SurfaceWhite,
                unfocusedContainerColor = SurfaceWhite,
                focusedIndicatorColor = Blue,
                unfocusedIndicatorColor = Line
            )
        )
        Surface(color = SurfaceWhite, shape = RoundedCornerShape(12.dp), border = androidx.compose.foundation.BorderStroke(1.dp, Line)) {
            Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(7.dp)) {
                Text("SIGN-IN SECURITY", color = Blue, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                Text("A username or phone number only locates the account. This preview has no server sign-in yet; the production design will require a device-bound key, passkey or approved recovery—not the phone number alone.", color = Ink, fontSize = 12.sp, lineHeight = 18.sp)
            }
        }
        Button(
            onClick = { /* Authentication is intentionally not wired in Phase 1. */ },
            enabled = false,
            modifier = Modifier.fillMaxWidth().height(49.dp),
            shape = RoundedCornerShape(11.dp),
            colors = ButtonDefaults.buttonColors(disabledContainerColor = Color(0xFFD9DCE8), disabledContentColor = Color(0xFF6E748A))
        ) {
            Text("CONTINUE  ·  AUTH NOT CONNECTED", fontSize = 10.sp, letterSpacing = 0.7.sp, fontWeight = FontWeight.Bold)
        }
        Text("Phone discovery will be opt-in. Raw address books will not be uploaded for contact matching.", color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
        HorizontalDivider(color = Line, thickness = 0.7.dp)
        Text("THIS DEVICE", color = Muted, fontSize = 9.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
        InfoLine("Local device ID", if (deviceId.length > 12) "${deviceId.take(8)}…${deviceId.takeLast(4)}" else deviceId)
        InfoLine("Account identity key", identityKeyStatus)
        InfoLine("Device signing key", signingKeyStatus)
        InfoLine("Server registration", "Not connected yet")
        if (deviceIdentityError != null) {
            Text(deviceIdentityError!!, color = Coral, fontSize = 10.sp, lineHeight = 15.sp)
        }
    }
}

@Composable
private fun ChatPreviewScreen(conversation: Conversation, onBack: () -> Unit) {
    Column(modifier = Modifier.fillMaxSize().padding(horizontal = 18.dp).padding(top = 14.dp, bottom = 12.dp), verticalArrangement = Arrangement.spacedBy(14.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("‹", color = Blue, fontSize = 31.sp, modifier = Modifier.clickable(onClick = onBack))
            Box(modifier = Modifier.size(39.dp).clip(RoundedCornerShape(13.dp)).background(conversation.tint), contentAlignment = Alignment.Center) {
                Text(conversation.initials, color = Ink, fontSize = 11.sp, fontWeight = FontWeight.Bold)
            }
            Column(modifier = Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                Text(conversation.name, color = Ink, fontSize = 14.sp, fontWeight = FontWeight.SemiBold)
                Text("${conversation.handle}  ·  PREVIEW", color = Muted, fontSize = 9.sp, letterSpacing = 0.45.sp)
            }
            Text("···", color = Ink, fontSize = 22.sp)
        }
        HorizontalDivider(color = Line, thickness = 0.7.dp)
        PreviewStrip()
        Column(modifier = Modifier.weight(1f).fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Text("TODAY  ·  SAMPLE THREAD", color = Muted, fontSize = 9.sp, textAlign = androidx.compose.ui.text.style.TextAlign.Center, modifier = Modifier.fillMaxWidth(), letterSpacing = 0.9.sp)
            MessageBubble("The new workspace should feel more like a calm desk than another inbox.", false)
            MessageBubble("Agreed. Keep the hierarchy clear and the controls quiet.", true)
            MessageBubble("I will send the updated direction in a moment.", false)
            Text("These are static sample messages. No message has been sent or encrypted.", color = Muted, fontSize = 10.sp, lineHeight = 14.sp, modifier = Modifier.padding(top = 8.dp))
        }
        Surface(color = SurfaceWhite, shape = RoundedCornerShape(12.dp), border = androidx.compose.foundation.BorderStroke(1.dp, Line)) {
            Row(modifier = Modifier.padding(horizontal = 13.dp, vertical = 14.dp), verticalAlignment = Alignment.CenterVertically) {
                Text("＋", color = Blue, fontSize = 20.sp)
                Spacer(Modifier.width(10.dp))
                Text("Encrypted composer is not connected yet", color = Muted, fontSize = 11.sp, modifier = Modifier.weight(1f))
                Text("↗", color = Muted, fontSize = 17.sp)
            }
        }
    }
}

@Composable
private fun MessageBubble(text: String, outgoing: Boolean) {
    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = if (outgoing) Arrangement.End else Arrangement.Start) {
        Surface(
            color = if (outgoing) Blue else SurfaceWhite,
            shape = RoundedCornerShape(topStart = 14.dp, topEnd = 14.dp, bottomEnd = if (outgoing) 4.dp else 14.dp, bottomStart = if (outgoing) 14.dp else 4.dp),
            border = if (outgoing) null else androidx.compose.foundation.BorderStroke(1.dp, Line),
            modifier = Modifier.fillMaxWidth(0.83f)
        ) {
            Text(text, color = if (outgoing) Color.White else Ink, fontSize = 13.sp, lineHeight = 19.sp, modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp))
        }
    }
}
