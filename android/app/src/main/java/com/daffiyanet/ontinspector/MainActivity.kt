package com.daffiyanet.ontinspector

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.TextButton
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.DrawerValue
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalDrawerSheet
import androidx.compose.material3.ModalNavigationDrawer
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.rememberDrawerState
import androidx.compose.runtime.Composable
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
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.daffiyanet.ontinspector.core.AccountStore
import com.daffiyanet.ontinspector.core.Hashing
import com.daffiyanet.ontinspector.core.NetProbe
import com.daffiyanet.ontinspector.core.TelnetSession
import com.daffiyanet.ontinspector.core.CatalogCommand
import com.daffiyanet.ontinspector.core.CommandCatalog
import com.daffiyanet.ontinspector.core.ConfigReader
import com.daffiyanet.ontinspector.core.LanDevices
import com.daffiyanet.ontinspector.core.Updater
import com.daffiyanet.ontinspector.core.XmlAnalyzer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

// Palette identical to the desktop edition (app/theme.py).
private val Bg = Color(0xFF0B1220)
private val BgAlt = Color(0xFF111A2B)
private val Panel = Color(0xFF141F33)
private val PanelAlt = Color(0xFF1A2740)
private val Border = Color(0xFF22314D)
private val Ink = Color(0xFFE6EDF7)
private val InkDim = Color(0xFF8FA3C0)
private val Accent = Color(0xFF2F7BFF)
private val Cyan = Color(0xFF22D3EE)
private val OkGreen = Color(0xFF34D399)
private val Warn = Color(0xFFFBBF24)
private val LogBg = Color(0xFF070D17)

private val NAV = listOf(
    "Dashboard", "Telnet Manager", "Device Information",
    "Configuration Inspector", "SHA-256 Analyzer", "Backup Manager",
    "Network Diagnostics", "Perangkat Terhubung", "Access Recovery",
    "Application Settings", "About"
)

private const val APP_VERSION = "1.7.6"
private const val DEV_CONTACT = "Dev: Indra (DaffiyaNet) - WA 085161643719"
private const val DEV_WHATSAPP_URL = "https://wa.me/6285161643719"
private val ROUTER_TYPES = listOf("Huawei", "ZTE", "FiberHome", "Umum")

@Composable
fun DevContact() {
    val context = LocalContext.current
    Text(DEV_CONTACT, color = InkDim, fontSize = 13.sp)
    GhostButton("Chat WhatsApp Dev") {
        try {
            context.startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(DEV_WHATSAPP_URL)))
        } catch (e: Exception) {
            // No browser/WhatsApp handler: contact text above stays visible.
        }
    }
}

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(
                colorScheme = darkColorScheme(
                    primary = Accent, onPrimary = Color.White,
                    secondary = Cyan, background = Bg, onBackground = Ink,
                    surface = Panel, onSurface = Ink,
                    surfaceVariant = PanelAlt, onSurfaceVariant = InkDim,
                    outline = Border
                )
            ) { InspectorApp() }
        }
    }
}

@Composable
fun Logo(modifier: Modifier = Modifier) {
    Canvas(modifier.size(46.dp)) {
        val w = size.width; val h = size.height
        val top = Offset(w * 0.5f, h * 0.18f)
        val left = Offset(w * 0.18f, h * 0.62f)
        val right = Offset(w * 0.82f, h * 0.62f)
        val bottom = Offset(w * 0.5f, h * 0.86f)
        val nodes = listOf(top, left, right, bottom)
        for (a in nodes) for (b in nodes) if (a != b)
            drawLine(Accent, a, b, strokeWidth = 3f)
        drawCircle(Cyan, w * 0.13f, top)
        drawCircle(Accent, w * 0.13f, left)
        drawCircle(Accent, w * 0.13f, right)
        drawCircle(Ink, w * 0.10f, bottom)
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InspectorApp() {
    val context = LocalContext.current
    val accounts = remember { AccountStore(context) }
    var currentUser by remember { mutableStateOf<String?>(null) }
    var currentSessionId by remember { mutableStateOf<String?>(null) }
    var checkingSession by remember { mutableStateOf(true) }
    LaunchedEffect(Unit) {
        val remembered = withContext(Dispatchers.IO) { accounts.autoLogin() }
        if (remembered != null) {
            currentUser = remembered.first
            currentSessionId = remembered.second
        }
        checkingSession = false
    }
    if (checkingSession) {
        Column(
            Modifier.fillMaxSize().background(Bg).padding(20.dp),
            verticalArrangement = Arrangement.Center
        ) { Text("Memeriksa sesi login...", color = InkDim) }
        return
    }
    if (currentUser == null) {
        LoginScreen(accounts) { user, sessionId ->
            currentUser = user
            currentSessionId = sessionId
        }
        return
    }
    var updateInfo by remember { mutableStateOf<Updater.UpdateInfo?>(null) }
    var updateDismissed by remember { mutableStateOf(false) }
    LaunchedEffect(Unit) {
        try {
            val info = withContext(Dispatchers.IO) { Updater.checkUpdate(context) }
            if (info.updateAvailable) updateInfo = info
        } catch (e: Exception) {
            // Tanpa internet / GitHub tidak terjangkau: diam saja saat start.
        }
    }
    var page by remember { mutableStateOf(0) }
    var host by remember { mutableStateOf("192.168.100.1") }
    var routerType by remember { mutableStateOf("Huawei") }
    var connected by remember { mutableStateOf(false) }
    var deviceSummary by remember { mutableStateOf("Not connected") }
    val log = remember { mutableStateListOf("Application started.", "No device connected.") }
    val session = remember { TelnetSession() }
    val drawer = rememberDrawerState(DrawerValue.Closed)
    val scope = rememberCoroutineScope()
    // Riwayat menu untuk tombol Back bertahap: kembali ke menu sebelumnya,
    // bukan langsung keluar aplikasi.
    val navHistory = remember { mutableStateListOf<Int>() }
    var lastBackPressAt by remember { mutableStateOf(0L) }
    val navigateTo: (Int) -> Unit = { target ->
        if (target != page) {
            navHistory.add(page)
            page = target
        }
        lastBackPressAt = 0L
    }

    val pendingUpdate = updateInfo
    BackHandler {
        when {
            // Dialog update terbuka: Back menutup dialog dulu.
            // (Dialog lain, mis. konfirmasi perintah Telnet, adalah
            // AlertDialog yang menutup dirinya sendiri saat Back.)
            pendingUpdate != null && !updateDismissed ->
                updateDismissed = true
            // Drawer terbuka: Back menutup drawer dulu.
            drawer.isOpen -> scope.launch { drawer.close() }
            // Ada riwayat: kembali ke menu sebelumnya.
            navHistory.isNotEmpty() -> {
                page = navHistory.removeAt(navHistory.lastIndex)
                lastBackPressAt = 0L
            }
            // Tanpa riwayat tapi bukan Dashboard: kembali ke Dashboard.
            page != 0 -> {
                page = 0
                lastBackPressAt = 0L
            }
            // Sudah di Dashboard/awal: tekan Back dua kali untuk keluar.
            else -> {
                val now = System.currentTimeMillis()
                if (now - lastBackPressAt < 2000L) {
                    (context as? ComponentActivity)?.finish()
                } else {
                    lastBackPressAt = now
                    Toast.makeText(
                        context,
                        "Tekan Back sekali lagi untuk keluar",
                        Toast.LENGTH_SHORT
                    ).show()
                }
            }
        }
    }
    if (pendingUpdate != null && !updateDismissed) {
        UpdateDialog(pendingUpdate) { updateDismissed = true }
    }

    ModalNavigationDrawer(
        drawerState = drawer,
        drawerContent = {
            ModalDrawerSheet(
                modifier = Modifier.width(320.dp),
                drawerContainerColor = BgAlt
            ) {
                Column(Modifier.padding(20.dp).verticalScroll(rememberScrollState())) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Logo()
                        Spacer(Modifier.width(12.dp))
                        Column {
                            Text("Universal ONT", color = Ink, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                            Text("Inspector Pro", color = Cyan, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                            Text("v$APP_VERSION  •  DaffiyaNet", color = InkDim, fontSize = 13.sp)
                        }
                    }
                    Spacer(Modifier.height(18.dp))
                    NAV.forEachIndexed { i, title ->
                        NavigationDrawerItem(
                            label = { Text(title, fontSize = 15.sp, softWrap = true, overflow = TextOverflow.Visible, fontWeight = if (page == i) FontWeight.Bold else FontWeight.Normal) },
                            selected = page == i,
                            onClick = { navigateTo(i); scope.launch { drawer.close() } },
                            shape = RoundedCornerShape(10.dp),
                            colors = NavigationDrawerItemDefaults.colors(
                                selectedContainerColor = Accent,
                                selectedTextColor = Color.White,
                                unselectedContainerColor = Color.Transparent,
                                unselectedTextColor = Ink
                            )
                        )
                        Spacer(Modifier.height(4.dp))
                    }
                    Spacer(Modifier.height(14.dp))
                    StatusChip(connected)
                    Spacer(Modifier.height(14.dp))
                    Text(
                        "Masuk sebagai: ${currentUser ?: ""}",
                        color = InkDim, fontSize = 13.sp
                    )
                    Spacer(Modifier.height(8.dp))
                    GhostButton("LOGOUT") {
                        scope.launch {
                            drawer.close()
                            withContext(Dispatchers.IO) {
                                accounts.logoutSession(
                                    currentSessionId, currentUser ?: "")
                            }
                            currentSessionId = null
                            currentUser = null
                            navHistory.clear()
                            page = 0
                        }
                    }
                }
            }
        }
    ) {
        Scaffold(
            containerColor = Bg,
            topBar = {
                TopAppBar(
                    colors = TopAppBarDefaults.topAppBarColors(
                        containerColor = BgAlt, titleContentColor = Ink
                    ),
                    navigationIcon = {
                        Text(
                            "☰", color = Ink, fontSize = 24.sp,
                            modifier = Modifier
                                .clickable { scope.launch { drawer.open() } }
                                .padding(horizontal = 16.dp, vertical = 8.dp)
                        )
                    },
                    title = {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Logo(Modifier.size(34.dp))
                            Spacer(Modifier.width(10.dp))
                            Column {
                                Text(NAV[page], fontSize = 17.sp, softWrap = true, overflow = TextOverflow.Visible, fontWeight = FontWeight.Bold)
                                Text("Universal ONT Inspector Pro", color = InkDim, fontSize = 12.sp, softWrap = true)
                            }
                        }
                    },
                    actions = { Box(Modifier.padding(end = 14.dp)) { StatusChip(connected) } }
                )
            },
            bottomBar = {
                Box(
                    Modifier.fillMaxWidth().background(BgAlt).padding(horizontal = 16.dp, vertical = 8.dp)
                ) {
                    Text(
                        "${NAV[page]}  -  Universal ONT Inspector Pro $APP_VERSION",
                        color = InkDim, fontSize = 12.sp
                    )
                }
            }
        ) { padding ->
            Column(
                Modifier.padding(padding).fillMaxSize().background(Bg)
                    .padding(16.dp).verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
              SelectionContainer {
               // Column wajib: tanpa ini semua panel halaman bertumpuk
               // saling menutupi (SelectionContainer bukan ColumnScope),
               // sehingga panel Terminal menutupi panel Connection.
               Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
                when (page) {
                    0 -> DashboardPage(host, { host = it }, routerType, { routerType = it }, connected, deviceSummary, log) { navigateTo(it) }
                    1 -> TelnetPage(host, { host = it }, routerType, { routerType = it }, session,
                        onState = { c, s -> connected = c; if (s.isNotEmpty()) deviceSummary = s },
                        log = { log.add(it) })
                    2 -> DeviceInfoPage(host, connected, session, deviceSummary)
                    3 -> ConfigPage(routerType) { routerType = it }
                    4 -> HashPage()
                    5 -> BackupPage()
                    6 -> DiagnosticsPage(host, { host = it })
                    7 -> LanDevicesPage(host, { host = it })
                    8 -> RecoveryPage(host, { host = it })
                    9 -> SettingsPage(host, { host = it }, accounts, currentUser ?: "", currentSessionId) { currentUser = null; currentSessionId = null; navHistory.clear(); page = 0 }
                    else -> AboutPage()
                }
               }
              }
            }
        }
    }
}


@Composable
fun LoginScreen(accounts: AccountStore, onSignedIn: (String, String) -> Unit) {
    var mode by remember { mutableStateOf("login") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf("") }
    var info by remember { mutableStateOf("") }
    var rememberDevice by remember { mutableStateOf(true) }
    val scope = rememberCoroutineScope()

    Column(
        Modifier.fillMaxSize().background(Bg).padding(20.dp)
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        Spacer(Modifier.height(28.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Logo(Modifier.size(56.dp))
            Spacer(Modifier.width(14.dp))
            Column {
                Text("Universal ONT", color = Ink, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text("Inspector Pro", color = Cyan, fontSize = 24.sp, fontWeight = FontWeight.Bold)
                Text("v$APP_VERSION  \u2022  DaffiyaNet", color = InkDim, fontSize = 13.sp)
            }
        }
        PageTitle(
            if (mode == "login") "Login" else "Daftar Akun",
            "Akun tersimpan lokal di perangkat ini."
        )
        PanelCard(if (mode == "login") "Masuk" else "Buat akun baru") {
            Field(username, { username = it }, "Username")
            Field(password, { password = it }, "Sandi", password = true)
            if (mode == "register") {
                Field(confirm, { confirm = it }, "Ulangi sandi", password = true)
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(
                    checked = rememberDevice,
                    onCheckedChange = { rememberDevice = it })
                Text("Ingat Perangkat Ini", color = Ink, fontSize = 15.sp)
            }
            if (error.isNotEmpty()) {
                Text(error, color = Color(0xFFF87171), fontSize = 14.sp)
            }
            if (info.isNotEmpty()) {
                Text(info, color = OkGreen, fontSize = 14.sp)
            }
            PrimaryButton(if (mode == "login") "LOGIN" else "DAFTAR") {
                error = ""; info = ""
                if (mode == "register" && password != confirm) {
                    error = "Sandi dan ulangi sandi tidak sama."
                } else {
                    val user = username
                    val pass = password
                    password = ""; confirm = ""
                    scope.launch {
                        val remember = rememberDevice
                        val result = withContext(Dispatchers.IO) {
                            var registerError: String? = null
                            val signedIn = if (mode == "login") {
                                accounts.authenticate(user, pass)
                            } else {
                                registerError = accounts.register(user, pass)
                                if (registerError == null)
                                    accounts.authenticate(user, pass)
                                else null
                            }
                            if (signedIn != null) {
                                val sessionId = accounts.createSession(
                                    signedIn, remember)
                                Triple(null, signedIn, sessionId)
                            } else {
                                Triple(
                                    registerError
                                        ?: "Username atau sandi salah.",
                                    null, null)
                            }
                        }
                        val (err, signedIn, sessionId) = result
                        if (signedIn != null && sessionId != null) {
                            onSignedIn(signedIn, sessionId)
                        } else {
                            error = err ?: "Gagal. Coba lagi."
                        }
                    }
                }
            }
            GhostButton(
                if (mode == "login") "Belum punya akun? DAFTAR" else "Sudah punya akun? LOGIN"
            ) {
                mode = if (mode == "login") "register" else "login"
                error = ""; info = ""; password = ""; confirm = ""
            }
            DevContact()
        }
    }
}

@Composable
fun StatusChip(connected: Boolean) {
    Row(
        Modifier.clip(RoundedCornerShape(50))
            .background(if (connected) Color(0xFF123527) else Panel)
            .border(1.dp, if (connected) OkGreen else Border, RoundedCornerShape(50))
            .padding(horizontal = 12.dp, vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically
    ) {
        Box(Modifier.size(8.dp).clip(CircleShape).background(if (connected) OkGreen else InkDim))
        Spacer(Modifier.width(7.dp))
        Text(
            if (connected) "CONNECTED" else "DISCONNECTED",
            color = if (connected) OkGreen else InkDim,
            fontSize = 11.sp, fontWeight = FontWeight.Bold
        )
    }
}

@Composable
fun PanelCard(title: String, content: @Composable () -> Unit) {
    Card(
        Modifier.fillMaxWidth(),
        shape = RoundedCornerShape(16.dp),
        colors = CardDefaults.cardColors(containerColor = Panel),
        border = androidx.compose.foundation.BorderStroke(1.dp, Border)
    ) {
        Column(Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text(title, color = Cyan, fontSize = 16.sp, softWrap = true, fontWeight = FontWeight.Bold)
            content()
        }
    }
}

@Composable
fun Field(
    value: String, onChange: (String) -> Unit, label: String,
    modifier: Modifier = Modifier.fillMaxWidth(),
    password: Boolean = false, number: Boolean = false, singleLine: Boolean = true
) {
    val clipboard = LocalClipboardManager.current
    Column(modifier) {
        OutlinedTextField(
            value, onChange, label = { Text(label) },
            modifier = Modifier.fillMaxWidth(),
            singleLine = singleLine, shape = RoundedCornerShape(12.dp),
            visualTransformation = if (password) PasswordVisualTransformation()
            else androidx.compose.ui.text.input.VisualTransformation.None,
            keyboardOptions = KeyboardOptions(
                keyboardType = if (number) KeyboardType.Number else KeyboardType.Text
            ),
            colors = OutlinedTextFieldDefaults.colors(
                focusedBorderColor = Accent, unfocusedBorderColor = Border,
                focusedLabelColor = Cyan, unfocusedLabelColor = InkDim,
                focusedTextColor = Ink, unfocusedTextColor = Ink,
                focusedContainerColor = PanelAlt, unfocusedContainerColor = PanelAlt
            )
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            GhostButton("SALIN") { clipboard.setText(AnnotatedString(value)) }
            GhostButton("TEMPEL") {
                clipboard.getText()?.text?.let { onChange(it) }
            }
        }
    }
}

@Composable
fun PrimaryButton(
    text: String, enabled: Boolean = true,
    modifier: Modifier = Modifier, onClick: () -> Unit
) {
    Button(
        onClick, enabled = enabled, modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Color.White)
    ) {
        Text(text, fontWeight = FontWeight.Bold, softWrap = true,
            textAlign = TextAlign.Center, overflow = TextOverflow.Visible)
    }
}

@Composable
fun GhostButton(
    text: String, enabled: Boolean = true,
    modifier: Modifier = Modifier, onClick: () -> Unit
) {
    OutlinedButton(
        onClick, enabled = enabled, modifier = modifier,
        shape = RoundedCornerShape(12.dp),
        border = androidx.compose.foundation.BorderStroke(1.dp, Border),
        colors = ButtonDefaults.outlinedButtonColors(contentColor = Cyan)
    ) {
        Text(text, fontWeight = FontWeight.Bold, softWrap = true,
            textAlign = TextAlign.Center, overflow = TextOverflow.Visible)
    }
}

/** Blok terakhir output terminal: mulai dari perintah "$ ..." terakhir. */
private fun lastOutputBlock(text: String): String {
    val marker = text.lastIndexOf("\n$ ")
    val block = if (marker >= 0) text.substring(marker + 1) else text
    return block.trim()
}

@Composable
fun OutputCard(text: String, showCopyButtons: Boolean = true) {
    if (text.isEmpty()) return
    val clipboard = LocalClipboardManager.current
    var copied by remember(text) { mutableStateOf("") }
    Card(
        Modifier.fillMaxWidth(), shape = RoundedCornerShape(14.dp),
        colors = CardDefaults.cardColors(containerColor = LogBg),
        border = androidx.compose.foundation.BorderStroke(1.dp, Border)
    ) {
        Column(Modifier.padding(14.dp)) {
            if (showCopyButtons) {
                Row(
                    Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    GhostButton("SALIN OUTPUT", modifier = Modifier.weight(1f)) {
                        clipboard.setText(AnnotatedString(text))
                        copied = "Seluruh output tersalin."
                    }
                    GhostButton("SALIN BLOK TERAKHIR", modifier = Modifier.weight(1f)) {
                        clipboard.setText(AnnotatedString(lastOutputBlock(text)))
                        copied = "Blok terakhir tersalin."
                    }
                }
                if (copied.isNotEmpty())
                    Text(copied, color = OkGreen, fontSize = 12.sp)
                Spacer(Modifier.height(8.dp))
            }
            SelectionContainer {
                // softWrap breaks even unspaced tokens ($2..., hex) so
                // nothing is clipped horizontally; vertical scroll for
                // long output, horizontal scroll as a fallback.
                Box(
                    Modifier.heightIn(max = 560.dp)
                        .verticalScroll(rememberScrollState())
                        .horizontalScroll(rememberScrollState())
                ) {
                    Text(
                        text, color = Color(0xFFCFE3FF),
                        modifier = Modifier.fillMaxWidth(),
                        softWrap = true, overflow = TextOverflow.Visible,
                        fontFamily = FontFamily.Monospace,
                        fontSize = 13.sp, lineHeight = 19.sp
                    )
                }
            }
        }
    }
}

@Composable
fun PageTitle(title: String, subtitle: String) {
    Column {
        Text(title, color = Ink, fontSize = 26.sp, softWrap = true,
            overflow = TextOverflow.Visible, fontWeight = FontWeight.Bold)
        Text(subtitle, color = InkDim, fontSize = 14.sp, softWrap = true)
    }
}

@Composable
fun DashboardPage(
    host: String, onHost: (String) -> Unit,
    routerType: String, onRouterType: (String) -> Unit,
    connected: Boolean,
    deviceSummary: String, log: List<String>, go: (Int) -> Unit
) {
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PageTitle("Dashboard", "Inspect, diagnose, and back up Huawei ONTs — read-only by default.")
    val cards = listOf(
        Triple("Device", if (connected) "Connected" else "Not connected", deviceSummary),
        Triple("Configuration", "Inspector ready", "Inspect hw_ctree.xml safely"),
        Triple("Backup", "Integrity check", "SHA-256 verification"),
        Triple("Diagnostics", "Ready", "Optical • WAN • PPPoE")
    )
    cards.chunked(2).forEach { rowCards ->
        Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            rowCards.forEach { (t, v, s) ->
                Card(
                    Modifier.weight(1f), shape = RoundedCornerShape(16.dp),
                    colors = CardDefaults.cardColors(containerColor = Panel),
                    border = androidx.compose.foundation.BorderStroke(1.dp, Border)
                ) {
                    Column(Modifier.padding(16.dp)) {
                        Text(t, color = Cyan, fontWeight = FontWeight.Bold, fontSize = 14.sp)
                        Spacer(Modifier.height(10.dp))
                        Text(v, color = Ink, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                        Text(s, color = InkDim, fontSize = 12.sp)
                    }
                }
            }
        }
    }
    PanelCard("Quick detect") {
        Field(host, onHost, "IP / host ONT")
        Text("Type router", color = InkDim, fontSize = 13.sp)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            ROUTER_TYPES.forEach { type ->
                if (type == routerType) PrimaryButton(type) { onRouterType(type) }
                else GhostButton(type) { onRouterType(type) }
            }
        }
        Text(
            "Type router dipakai bersama untuk katalog perintah Telnet " +
                "dan petunjuk merek pembaca config.",
            color = InkDim, fontSize = 12.sp
        )
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton("DETEKSI PERANGKAT", !busy) {
                busy = true; output = "Memeriksa..."
                scope.launch {
                    output = withContext(Dispatchers.IO) { detectText(host) }
                    busy = false
                }
            }
            GhostButton("TELNET MANAGER") { go(1) }
        }
        OutputCard(output)
    }
    PanelCard("Session log") {
        log.takeLast(8).forEach { Text(it, color = InkDim, fontSize = 13.sp) }
    }
}

private fun detectText(host: String): String {
    val r = NetProbe.detect(host)
    return buildString {
        r.error?.let { appendLine(it) }
        appendLine("Host: ${r.host}")
        appendLine("Ter-resolve: ${r.resolved ?: "-"}")
        appendLine("Ping: ${if (r.reachable) "OK ${r.pingMs} ms" else "tidak menjawab"}")
        r.ports.forEach { p ->
            appendLine(
                "Port ${p.port}: ${if (p.open) "TERBUKA ${p.latencyMs} ms" else "tertutup"}" +
                    (p.banner?.let { " | banner: $it" } ?: "")
            )
        }
    }
}

@Composable
fun TelnetPage(
    host: String, onHost: (String) -> Unit,
    routerType: String, onRouterType: (String) -> Unit,
    session: TelnetSession,
    onState: (Boolean, String) -> Unit, log: (String) -> Unit
) {
    var port by remember { mutableStateOf("23") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var command by remember { mutableStateOf("display version") }
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    var loggedIn by remember { mutableStateOf(false) }
    var pending by remember { mutableStateOf<Pair<String, String>?>(null) }
    val paramValues = remember { mutableMapOf<String, String>() }
    val scope = rememberCoroutineScope()
    fun sendCatalog(command: String, danger: Boolean, note: String) {
        if (!loggedIn) { output += "\nLogin Telnet dulu."; return }
        if (danger) { pending = command to note; return }
        busy = true
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                try { session.execute(command) } catch (e: Exception) { "Gagal: ${e.message}" }
            }
            output = (output + "\n$ " + command + "\n" + result).takeLast(60000)
            busy = false
        }
    }
    pending?.let { (command, note) ->
        AlertDialog(
            onDismissRequest = { pending = null },
            title = { Text("Konfirmasi perintah") },
            text = { Text("Kirim perintah ini ke modem?\n\n$command\n\n$note") },
            confirmButton = {
                TextButton(onClick = {
                    pending = null; busy = true
                    scope.launch {
                        val result = withContext(Dispatchers.IO) {
                            try { session.execute(command) } catch (e: Exception) { "Gagal: ${e.message}" }
                        }
                        output = (output + "\n$ " + command + "\n" + result).takeLast(60000)
                        busy = false
                    }
                }) { Text("KIRIM") }
            },
            dismissButton = { TextButton(onClick = { pending = null }) { Text("BATAL") } }
        )
    }
    PageTitle("Telnet Manager", "Manual authorized login. Credentials are never stored or logged.")
    PanelCard("Login Telnet") {
        // Keempat kolom ditumpuk vertikal lebar penuh: susunan Port+Username
        // dalam satu Row membuat keduanya hilang/terpotong di layar kecil.
        Field(host, onHost, "IP / host ONT")
        Field(port, { port = it }, "Port", number = true)
        Field(username, { username = it }, "Username")
        Field(password, { password = it }, "Sandi", password = true)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton("CONNECT + LOGIN", !busy) {
                busy = true; output = "Menghubungkan..."
                val pw = password; password = ""
                scope.launch {
                    val result = withContext(Dispatchers.IO) {
                        try {
                            session.connect(host, port.toIntOrNull() ?: 23)
                            session.login(username, pw)
                        } catch (e: Exception) { "Gagal: ${e.message}" }
                    }
                    output = result
                    val ok = !result.startsWith("Gagal")
                    loggedIn = ok
                    onState(ok, if (ok) "$host:${port}" else "")
                    log(if (ok) "Telnet connected to $host." else "Telnet login failed.")
                    busy = false
                }
            }
            GhostButton("DISCONNECT", !busy) {
                scope.launch(Dispatchers.IO) { session.close() }
                loggedIn = false
                onState(false, ""); output = "Terputus."; log("Telnet disconnected.")
            }
        }
    }
    PanelCard("Terminal Telnet (full akses)") {
        val clipboard = LocalClipboardManager.current
        Field(command, { command = it }, "Ketik perintah apa pun, seperti Termux")
        GhostButton("TEMPEL PERINTAH") {
            clipboard.getText()?.text?.let { command = it.trim() }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton("KIRIM PERINTAH", !busy) {
                busy = true
                val typed = command
                scope.launch {
                    val result = withContext(Dispatchers.IO) {
                        try { session.execute(typed) } catch (e: Exception) { "Gagal: ${e.message}" }
                    }
                    output = (output + "\n$ " + typed + "\n" + result).takeLast(60000)
                    busy = false
                }
            }
            GhostButton("Ctrl-C", !busy) {
                busy = true
                scope.launch {
                    val result = withContext(Dispatchers.IO) {
                        try { session.sendCtrlC() } catch (e: Exception) { "Gagal: ${e.message}" }
                    }
                    output = (output + "\n^C\n" + result).takeLast(60000)
                    busy = false
                }
            }
        }
        Text(
            "Terminal penuh: perintah apa pun yang kamu ketik dikirim apa adanya ke perangkatmu sesudah login manual. Hati-hati, perintah mengubah benar-benar dijalankan perangkat.",
            color = Warn, fontSize = 12.sp
        )
        OutputCard(output, showCopyButtons = true)
    }
    if (loggedIn) {
        PanelCard("Katalog Perintah Modem (sesudah login)") {
            Text("Merek modem", color = InkDim, fontSize = 13.sp)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                CommandCatalog.brands.forEach { b ->
                    if (b == routerType) PrimaryButton(b, !busy) { onRouterType(b) }
                    else GhostButton(b, !busy) { onRouterType(b) }
                }
            }
            PrimaryButton("SIMPAN PERMANEN", !busy) {
                sendCatalog(CommandCatalog.saveCommand(routerType), true,
                    "Simpan permanen konfigurasi $routerType.")
            }
            Text(
                "Tombol mengirim perintah ke sesi login ini. Perintah bertanda template " +
                    "sintaksnya beda antar model/firmware: cek parameter dan peringatan " +
                    "sebelum kirim. Ketik bebas tetap bisa di terminal atas.",
                color = Warn, fontSize = 12.sp
            )
            var currentGroup = ""
            CommandCatalog.commandsFor(routerType).forEach { cmd: CatalogCommand ->
                if (cmd.group != currentGroup) {
                    currentGroup = cmd.group
                    Text(currentGroup, color = Cyan, fontWeight = FontWeight.Bold, fontSize = 15.sp)
                }
                Text(cmd.templateText, color = InkDim, fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace)
                cmd.params.forEach { param ->
                    var value by remember(cmd.label, param.name) {
                        mutableStateOf(paramValues[cmd.label + param.name] ?: param.default)
                    }
                    Field(value, {
                        value = it; paramValues[cmd.label + param.name] = it
                    }, param.label)
                }
                GhostButton(
                    cmd.label + if (cmd.template) " [template]" else "", !busy
                ) {
                    val values = cmd.params.associate {
                        it.name to (paramValues[cmd.label + it.name] ?: it.default)
                    }
                    sendCatalog(cmd.render(values), cmd.danger, cmd.note)
                }
                if (cmd.note.isNotEmpty())
                    Text(cmd.note, color = Warn, fontSize = 11.sp)
            }
        }
    }
}

@Composable
fun DeviceInfoPage(host: String, connected: Boolean, session: TelnetSession, summary: String) {
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PageTitle("Device Information", "Model, firmware, and hardware from the connected ONT.")
    PanelCard("Device") {
        Text(if (connected) "Connected: $summary" else "Not connected — buka Telnet Manager dulu.",
            color = if (connected) OkGreen else InkDim)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton("DETEKSI", !busy) {
                busy = true
                scope.launch {
                    output = withContext(Dispatchers.IO) { detectText(host) }
                    busy = false
                }
            }
            GhostButton("DISPLAY VERSION", !busy && connected) {
                busy = true
                scope.launch {
                    output = withContext(Dispatchers.IO) {
                        try { session.execute("display version") }
                        catch (e: Exception) { "Gagal: ${e.message}" }
                    }
                    busy = false
                }
            }
        }
        OutputCard(output)
    }
}

@Composable
fun ConfigPage(routerType: String, onRouterType: (String) -> Unit) {
    val brand = when (routerType) {
        "Huawei" -> "huawei"; "ZTE" -> "zte"; "FiberHome" -> "fiberhome"
        else -> "auto"
    }
    var fileName by remember { mutableStateOf("") }
    var fileBytes by remember { mutableStateOf<ByteArray?>(null) }
    var pasted by remember { mutableStateOf("") }
    var output by remember { mutableStateOf("") }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) scope.launch {
            val bytes = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openInputStream(uri)?.readBytes()
                } catch (e: Exception) { null }
            }
            fileBytes = bytes
            fileName = uri.lastPathSegment ?: "file"
            output = if (bytes == null) "File tidak terbaca"
                     else "File dimuat: $fileName (${bytes.size} byte). Tekan BACA FILE."
        }
    }
    PageTitle("Configuration Inspector",
        "Huawei / ZTE / FiberHome: .xml, .cnfg/.cfg, .bin, .exe. " +
            "Semua isi terbaca apa adanya, tanpa disembunyikan.")
    PanelCard("Pilih merek router") {
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf("Umum" to "Otomatis/Umum", "Huawei" to "Huawei",
                   "ZTE" to "ZTE", "FiberHome" to "FiberHome").forEach { (value, label) ->
                if (routerType == value) PrimaryButton(label) { onRouterType(value) }
                else GhostButton(label) { onRouterType(value) }
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            GhostButton("PILIH FILE") { picker.launch(arrayOf("*/*")) }
            PrimaryButton("BACA FILE", fileBytes != null || pasted.isNotEmpty()) {
                val bytes = fileBytes ?: pasted.toByteArray(Charsets.UTF_8)
                scope.launch {
                    output = withContext(Dispatchers.Default) {
                        ConfigReader.read(bytes, brand).render(fileName)
                    }
                }
            }
        }
        if (fileName.isNotEmpty()) {
            Text("File: $fileName", color = InkDim, fontSize = 13.sp)
        }
        val clipboard = LocalClipboardManager.current
        GhostButton("TEMPEL DARI CLIPBOARD") {
            clipboard.getText()?.text?.let { pasted = it; fileBytes = null; fileName = "" }
        }
        Field(pasted, { pasted = it }, "Atau tempel isi XML/teks di sini",
            Modifier.fillMaxWidth().heightIn(min = 110.dp, max = 220.dp), singleLine = false)
        OutputCard(output)
    }
}

@Composable
fun HashPage() {
    var text by remember { mutableStateOf("") }
    var output by remember { mutableStateOf("") }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) scope.launch {
            output = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openInputStream(uri)?.use {
                        "SHA-256 file:\n${Hashing.sha256Hex(it)}"
                    } ?: "File tidak terbaca"
                } catch (e: Exception) { "Gagal: ${e.message}" }
            }
        }
    }
    PageTitle("SHA-256 Analyzer", "Hash text or a file, verify integrity.")
    PanelCard("SHA-256") {
        Field(text, { text = it }, "Teks", singleLine = false)
        Row(horizontalArrangement = Arrangement.spacedBy(10.dp)) {
            PrimaryButton("HASH TEKS") { output = "SHA-256 teks:\n${Hashing.sha256Hex(text)}" }
            GhostButton("HASH FILE") { picker.launch(arrayOf("*/*")) }
        }
        OutputCard(output)
    }
}

@Composable
fun BackupPage() {
    var output by remember { mutableStateOf("") }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null) scope.launch {
            output = withContext(Dispatchers.IO) {
                try {
                    context.contentResolver.openInputStream(uri)?.use {
                        "File backup terbaca.\nSHA-256:\n${Hashing.sha256Hex(it)}\n\n" +
                            "Simpan hash ini untuk verifikasi integritas sebelum restore."
                    } ?: "File tidak terbaca"
                } catch (e: Exception) { "Gagal: ${e.message}" }
            }
        }
    }
    PageTitle("Backup Manager", "Verify a configuration backup before any restore.")
    PanelCard("Backup integrity") {
        Text(
            "Belum ada backup tersimpan di aplikasi Android. Pilih file backup " +
                "untuk memeriksa SHA-256-nya. Restore hanya lewat menu resmi perangkat.",
            color = InkDim, fontSize = 14.sp
        )
        PrimaryButton("PILIH FILE BACKUP") { picker.launch(arrayOf("*/*")) }
        OutputCard(output)
    }
}

@Composable
fun DiagnosticsPage(host: String, onHost: (String) -> Unit) {
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PageTitle("Network Diagnostics", "Ping, ports 23/80, and Web UI fingerprint — read-only.")
    PanelCard("Diagnostics") {
        Field(host, onHost, "IP / host ONT")
        PrimaryButton("JALANKAN DIAGNOSTIK", !busy) {
            busy = true; output = "Menjalankan diagnostik..."
            scope.launch {
                output = withContext(Dispatchers.IO) {
                    detectText(host) + "\n" + NetProbe.httpFingerprint(host)
                }
                busy = false
            }
        }
        OutputCard(output)
    }
}


@Composable
fun LanDevicesPage(host: String, onHost: (String) -> Unit) {
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PageTitle(
        "Perangkat Terhubung",
        "IP, MAC, nama host, dan status perangkat di WiFi/LAN ini. " +
            "Cookie/sesi perangkat lain tidak diambil."
    )
    PanelCard("Perangkat di jaringan lokal") {
        Field(host, onHost, "IP router")
        PrimaryButton("PINDAI PERANGKAT", !busy) {
            busy = true; output = "Memindai subnet lokal, tunggu sebentar..."
            scope.launch {
                output = withContext(Dispatchers.IO) {
                    LanDevices.render(LanDevices.scan(host), host)
                }
                busy = false
            }
        }
        OutputCard(output)
    }
}

@Composable
fun RecoveryPage(host: String, onHost: (String) -> Unit) {
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    PageTitle("Access Recovery", "Authorized procedures only. No bypass, no hidden accounts.")
    PanelCard("Check access paths") {
        Field(host, onHost, "IP / host ONT")
        PrimaryButton("CEK PORT 23/80", !busy) {
            busy = true
            scope.launch {
                output = withContext(Dispatchers.IO) { detectText(host) }
                busy = false
            }
        }
        Text(
            "• Web UI terbuka (80): login dengan akun resmi, cek menu ACL/maintenance.\n" +
                "• Telnet terbuka (23): login manual di Telnet Manager.\n" +
                "• Keduanya tertutup: minta akses admin resmi ke ISP, atau reset " +
                "pabrik dengan tombol fisik bila perangkat milik sendiri.\n" +
                "Aplikasi ini tidak membuka telnet dan tidak mengekstrak password.",
            color = InkDim, fontSize = 14.sp, lineHeight = 21.sp
        )
        OutputCard(output)
    }
}

@Composable
fun SettingsPage(
    host: String,
    onHost: (String) -> Unit,
    accounts: AccountStore,
    currentUser: String,
    currentSessionId: String?,
    onLoggedOut: () -> Unit
) {
    PageTitle("Application Settings", "Non-secret preferences only.")
    PanelCard("Connection defaults") {
        Field(host, onHost, "IP / host ONT default")
        Text(
            "Host ini dipakai bersama di Dashboard, Telnet, Diagnostik, dan " +
                "Access Recovery selama aplikasi terbuka. Password tidak pernah " +
                "disimpan. Tema: gelap navy, sama dengan edisi desktop.",
            color = InkDim, fontSize = 14.sp, lineHeight = 21.sp
        )
        DevContact()
    }
    UpdateCard()
    DeviceManagerCard(accounts, currentUser, currentSessionId, onLoggedOut)
}

@Composable
fun DeviceManagerCard(
    accounts: AccountStore,
    currentUser: String,
    currentSessionId: String?,
    onLoggedOut: () -> Unit
) {
    var output by remember { mutableStateOf("Memuat sesi...") }
    var sessionIds by remember { mutableStateOf<List<String>>(emptyList()) }
    var days by remember { mutableStateOf("") }
    var maxDevices by remember { mutableStateOf("") }
    var revokeNumber by remember { mutableStateOf("") }
    val scope = rememberCoroutineScope()
    val isAdmin = currentUser.lowercase() == AccountStore.DEV_USERNAME

    fun fmt(ts: Long): String =
        java.text.SimpleDateFormat("yyyy-MM-dd HH:mm", java.util.Locale.US)
            .format(java.util.Date(ts * 1000))

    fun refresh() {
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                val sessions = accounts.listSessions()
                val lines = mutableListOf<String>()
                if (sessions.isEmpty()) lines.add("Belum ada sesi login.")
                sessions.forEachIndexed { i, info ->
                    val status = when {
                        info.active -> "AKTIF"
                        info.revoked -> "DICABUT"
                        else -> "KEDALUWARSA"
                    }
                    val marker = if (info.sessionId == currentSessionId)
                        " (perangkat ini)" else ""
                    lines.add(
                        "[${i + 1}] ${info.username} - ${info.deviceName} " +
                            "(${info.deviceModel})$marker\n" +
                            "    status $status, login terakhir " +
                            "${fmt(info.lastLoginAt)}, kedaluwarsa " +
                            fmt(info.expiresAt))
                }
                if (isAdmin) {
                    lines.add("\nAkun lokal: " + accounts.listUsers().joinToString())
                    lines.add("Riwayat login terakhir:")
                    accounts.loginHistory(20).forEach { line ->
                        val parts = line.split(" ", limit = 2)
                        val at = parts[0].toLongOrNull()
                        lines.add(
                            "  " + (if (at != null) fmt(at) else parts[0]) +
                                " " + (parts.getOrNull(1) ?: ""))
                    }
                }
                Triple(lines.joinToString("\n"),
                    sessions.map { it.sessionId },
                    accounts.sessionDays to accounts.maxDevices)
            }
            output = result.first
            sessionIds = result.second
            days = result.third.first.toString()
            maxDevices = result.third.second.toString()
        }
    }
    LaunchedEffect(Unit) { refresh() }

    PanelCard("Device Manager (sesi login lokal)") {
        OutputCard(output)
        GhostButton("MUAT ULANG SESI") { refresh() }
        GhostButton("LOGOUT PERANGKAT INI") {
            scope.launch {
                withContext(Dispatchers.IO) {
                    accounts.logoutSession(currentSessionId, currentUser)
                }
                onLoggedOut()
            }
        }
        if (isAdmin) {
            Field(revokeNumber, { revokeNumber = it }, "Nomor sesi yang dicabut")
            GhostButton("CABUT SESI (ADMIN)") {
                val number = revokeNumber.toIntOrNull()
                if (number != null && number in 1..sessionIds.size) {
                    scope.launch {
                        withContext(Dispatchers.IO) {
                            accounts.revokeSession(sessionIds[number - 1])
                        }
                        refresh()
                    }
                }
            }
            GhostButton("LOGOUT SEMUA (ADMIN)") {
                scope.launch {
                    withContext(Dispatchers.IO) { accounts.logoutAll() }
                    refresh()
                }
            }
        }
        Field(days, { days = it }, "Masa berlaku sesi (hari)")
        Field(maxDevices, { maxDevices = it }, "Batas perangkat per akun")
        PrimaryButton("SIMPAN PENGATURAN SESI") {
            val d = days.toIntOrNull()
            val m = maxDevices.toIntOrNull()
            if (d != null && m != null) {
                scope.launch {
                    withContext(Dispatchers.IO) {
                        accounts.setSetting("session_days", maxOf(1, d))
                        accounts.setSetting("max_devices", maxOf(1, m))
                    }
                    refresh()
                }
            }
        }
    }
}

@Composable
fun AboutPage() {
    PageTitle("About", "Universal ONT Inspector Pro")
    PanelCard("Universal ONT Inspector Pro v$APP_VERSION") {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Logo(Modifier.size(64.dp))
            Spacer(Modifier.width(16.dp))
            Column {
                Text("DaffiyaNet", color = Ink, fontSize = 18.sp, fontWeight = FontWeight.Bold)
                Text("Android edition • min Android 8 (API 26)", color = InkDim, fontSize = 13.sp)
            }
        }
        Text(
            "Inspect, diagnose, and back up Huawei, ZTE, and FiberHome ONTs " +
                "Telnet and Web UI access. Read-only by default. No credential " +
                "bypass, no password extraction, no privilege escalation.\n\n" +
                "Telnet mengirim kredensial dalam plaintext dan tidak " +
                "mengautentikasi perangkat; gunakan hanya di jaringan LAN sendiri.",
            color = InkDim, fontSize = 14.sp, lineHeight = 21.sp
        )
        DevContact()
    }
    UpdateCard()
}


/** Cek update manual + download APK + buka installer Android. */
@Composable
fun UpdateCard() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var status by remember {
        mutableStateOf("Versi terinstall: v" + Updater.installedVersion(context))
    }
    var info by remember { mutableStateOf<Updater.UpdateInfo?>(null) }
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(-1) }

    fun downloadAndInstall(update: Updater.UpdateInfo) {
        if (!Updater.canInstallPackages(context)) {
            status = "Izinkan dulu \"Install aplikasi tidak dikenal\" untuk " +
                "aplikasi ini, lalu tekan DOWNLOAD & PERBARUI lagi."
            try { Updater.openInstallPermissionSettings(context) } catch (e: Exception) { }
            return
        }
        busy = true
        progress = 0
        status = "Mengunduh ${update.assetName}..."
        scope.launch {
            try {
                val apk = withContext(Dispatchers.IO) {
                    Updater.downloadApk(context, update) { percent ->
                        scope.launch { progress = percent }
                    }
                }
                status = "Download selesai. Tekan Install pada installer Android " +
                    "untuk memperbarui (Android mewajibkan konfirmasi pengguna)."
                Updater.openInstaller(context, apk)
            } catch (e: Exception) {
                status = "Download gagal: ${e.message}"
            }
            busy = false
            progress = -1
        }
    }

    PanelCard("Pembaruan Aplikasi") {
        Text(status, color = InkDim, fontSize = 14.sp, lineHeight = 21.sp)
        if (progress >= 0) {
            LinearProgressIndicator(
                progress = { progress / 100f },
                modifier = Modifier.fillMaxWidth(),
                color = Cyan, trackColor = PanelAlt
            )
            Text("Download: $progress%", color = Cyan, fontSize = 13.sp)
        }
        GhostButton("CEK UPDATE", enabled = !busy) {
            busy = true
            status = "Memeriksa GitHub Release terbaru..."
            scope.launch {
                try {
                    val result = withContext(Dispatchers.IO) {
                        Updater.checkUpdate(context)
                    }
                    info = result
                    status = if (result.updateAvailable)
                        "Versi baru tersedia: v${result.latestVersion} " +
                            "(terinstall v${result.currentVersion})."
                    else
                        "Sudah versi terbaru: v${result.currentVersion}."
                } catch (e: Exception) {
                    status = "Cek update gagal: ${e.message}"
                }
                busy = false
            }
        }
        val update = info
        if (update != null && update.updateAvailable) {
            PrimaryButton("DOWNLOAD & PERBARUI", enabled = !busy) {
                downloadAndInstall(update)
            }
        }
    }
}

/** Pemberitahuan versi baru saat aplikasi dibuka. */
@Composable
fun UpdateDialog(info: Updater.UpdateInfo, onDismiss: () -> Unit) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var progress by remember { mutableStateOf(-1) }
    var status by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = Panel,
        title = { Text("Versi baru tersedia", color = Ink, fontWeight = FontWeight.Bold) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text(
                    "Universal ONT Inspector Pro v${info.latestVersion} sudah rilis " +
                        "(terinstall v${info.currentVersion}). Download langsung " +
                        "dari aplikasi, tanpa membuka GitHub.",
                    color = InkDim, fontSize = 14.sp, lineHeight = 21.sp
                )
                if (progress >= 0) {
                    LinearProgressIndicator(
                        progress = { progress / 100f },
                        modifier = Modifier.fillMaxWidth(),
                        color = Cyan, trackColor = PanelAlt
                    )
                    Text("Download: $progress%", color = Cyan, fontSize = 13.sp)
                }
                if (status.isNotEmpty())
                    Text(status, color = Warn, fontSize = 13.sp, lineHeight = 19.sp)
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy,
                onClick = {
                    if (!Updater.canInstallPackages(context)) {
                        status = "Izinkan dulu \"Install aplikasi tidak dikenal\" " +
                            "untuk aplikasi ini, lalu tekan lagi."
                        try {
                            Updater.openInstallPermissionSettings(context)
                        } catch (e: Exception) { }
                    } else {
                        busy = true
                        progress = 0
                        scope.launch {
                            try {
                                val apk = withContext(Dispatchers.IO) {
                                    Updater.downloadApk(context, info) { percent ->
                                        scope.launch { progress = percent }
                                    }
                                }
                                status = "Download selesai, installer dibuka. " +
                                    "Tekan Install untuk memperbarui."
                                Updater.openInstaller(context, apk)
                            } catch (e: Exception) {
                                status = "Download gagal: ${e.message}"
                            }
                            busy = false
                            progress = -1
                        }
                    }
                }
            ) { Text("DOWNLOAD & PERBARUI", color = Cyan, fontWeight = FontWeight.Bold) }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) { Text("NANTI", color = InkDim) }
        }
    )
}
