package com.daffiyanet.ontinspector

import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Tab
import androidx.compose.material3.TabRow
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import com.daffiyanet.ontinspector.core.Hashing
import com.daffiyanet.ontinspector.core.NetProbe
import com.daffiyanet.ontinspector.core.TelnetSession
import com.daffiyanet.ontinspector.core.XmlAnalyzer
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme {
                InspectorApp()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun InspectorApp() {
    val tabs = listOf("Deteksi", "Telnet", "XML", "SHA-256", "Diagnostik")
    var selected by remember { mutableStateOf(0) }
    Scaffold(
        topBar = { TopAppBar(title = { Text("Huawei ONT Inspector Pro") }) }
    ) { padding ->
        Column(Modifier.padding(padding).fillMaxSize()) {
            TabRow(selectedTabIndex = selected) {
                tabs.forEachIndexed { index, title ->
                    Tab(
                        selected = selected == index,
                        onClick = { selected = index },
                        text = { Text(title) }
                    )
                }
            }
            Column(
                Modifier
                    .padding(16.dp)
                    .verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp)
            ) {
                when (selected) {
                    0 -> DetectTab()
                    1 -> TelnetTab()
                    2 -> XmlTab()
                    3 -> HashTab()
                    else -> DiagnosticsTab()
                }
            }
        }
    }
}

@Composable
fun OutputCard(text: String) {
    if (text.isEmpty()) return
    Card(Modifier.fillMaxWidth()) {
        Text(
            text,
            Modifier.padding(12.dp).heightIn(max = 420.dp)
                .verticalScroll(rememberScrollState()),
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.bodySmall
        )
    }
}

@Composable
fun DetectTab() {
    var host by remember { mutableStateOf("192.168.100.1") }
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Text("Deteksi perangkat (ping + port 23/80), tanpa kredensial.")
    OutlinedTextField(host, { host = it }, label = { Text("IP / host ONT") },
        modifier = Modifier.fillMaxWidth(), singleLine = true)
    Button(enabled = !busy, onClick = {
        busy = true; output = "Memeriksa..."
        scope.launch {
            output = withContext(Dispatchers.IO) {
                val r = NetProbe.detect(host)
                buildString {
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
            busy = false
        }
    }) { Text("DETEKSI PERANGKAT") }
    OutputCard(output)
}

@Composable
fun TelnetTab() {
    var host by remember { mutableStateOf("192.168.100.1") }
    var port by remember { mutableStateOf("23") }
    var username by remember { mutableStateOf("") }
    var password by remember { mutableStateOf("") }
    var command by remember { mutableStateOf("display version") }
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val session = remember { TelnetSession() }
    val scope = rememberCoroutineScope()
    Text("Telnet manual. Kredensial dimasukkan sendiri, tidak disimpan, " +
        "tidak ada kredensial bawaan. Perintah read-only saja.")
    OutlinedTextField(host, { host = it }, label = { Text("IP / host ONT") },
        modifier = Modifier.fillMaxWidth(), singleLine = true)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(port, { port = it }, label = { Text("Port") },
            modifier = Modifier.weight(1f), singleLine = true,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
        OutlinedTextField(username, { username = it }, label = { Text("Username") },
            modifier = Modifier.weight(2f), singleLine = true)
    }
    OutlinedTextField(password, { password = it }, label = { Text("Password") },
        modifier = Modifier.fillMaxWidth(), singleLine = true,
        visualTransformation = PasswordVisualTransformation())
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(enabled = !busy, onClick = {
            busy = true; output = "Menghubungkan..."
            scope.launch {
                output = withContext(Dispatchers.IO) {
                    try {
                        session.connect(host, port.toIntOrNull() ?: 23)
                        session.login(username, password)
                    } catch (e: Exception) {
                        "Gagal: ${e.message}"
                    }
                }
                password = ""
                busy = false
            }
        }) { Text("CONNECT + LOGIN") }
        OutlinedButton(enabled = !busy, onClick = {
            scope.launch(Dispatchers.IO) { session.close() }
            output = "Terputus."
        }) { Text("DISCONNECT") }
    }
    OutlinedTextField(command, { command = it }, label = { Text("Perintah read-only") },
        modifier = Modifier.fillMaxWidth(), singleLine = true)
    Button(enabled = !busy, onClick = {
        busy = true
        scope.launch {
            output = withContext(Dispatchers.IO) {
                try { session.execute(command) } catch (e: Exception) { "Gagal: ${e.message}" }
            }
            busy = false
        }
    }) { Text("KIRIM PERINTAH") }
    OutputCard(output)
}

@Composable
fun XmlTab() {
    var xml by remember { mutableStateOf("") }
    var output by remember { mutableStateOf("") }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                xml = withContext(Dispatchers.IO) {
                    try {
                        context.contentResolver.openInputStream(uri)
                            ?.bufferedReader()?.readText() ?: ""
                    } catch (e: Exception) {
                        ""
                    }
                }
            }
        }
    }
    Text("Analisis XML config (mis. hw_ctree.xml). Nilai kredensial disembunyikan.")
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }) { Text("PILIH FILE XML") }
        Button(enabled = xml.isNotEmpty(), onClick = {
            val r = XmlAnalyzer.analyze(xml)
            output = buildString {
                r.error?.let { appendLine(it) }
                appendLine("Elemen: ${r.elementCount}")
                appendLine("Nilai kredensial disembunyikan: ${r.withheldCount}")
                r.entries.forEach { e ->
                    appendLine("<${e.tag}>")
                    e.attributes.forEach { (k, v) -> appendLine("  $k = $v") }
                }
            }
        }) { Text("ANALISIS") }
    }
    OutlinedTextField(xml, { xml = it }, label = { Text("Isi XML") },
        modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 240.dp))
    OutputCard(output)
}

@Composable
fun HashTab() {
    var text by remember { mutableStateOf("") }
    var output by remember { mutableStateOf("") }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val picker = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                output = withContext(Dispatchers.IO) {
                    try {
                        context.contentResolver.openInputStream(uri)?.use { input ->
                            "SHA-256 file:\n${Hashing.sha256Hex(input)}"
                        } ?: "File tidak terbaca"
                    } catch (e: Exception) {
                        "Gagal: ${e.message}"
                    }
                }
            }
        }
    }
    Text("SHA-256 untuk teks atau file.")
    OutlinedTextField(text, { text = it }, label = { Text("Teks") },
        modifier = Modifier.fillMaxWidth())
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        Button(onClick = { output = "SHA-256 teks:\n${Hashing.sha256Hex(text)}" }) {
            Text("HASH TEKS")
        }
        OutlinedButton(onClick = { picker.launch(arrayOf("*/*")) }) { Text("HASH FILE") }
    }
    OutputCard(output)
}

@Composable
fun DiagnosticsTab() {
    var host by remember { mutableStateOf("192.168.100.1") }
    var output by remember { mutableStateOf("") }
    var busy by remember { mutableStateOf(false) }
    val scope = rememberCoroutineScope()
    Text("Diagnostik read-only: ping, port 23/80, sidik jari HTTP Web UI.")
    OutlinedTextField(host, { host = it }, label = { Text("IP / host ONT") },
        modifier = Modifier.fillMaxWidth(), singleLine = true)
    Button(enabled = !busy, onClick = {
        busy = true; output = "Menjalankan diagnostik..."
        scope.launch {
            output = withContext(Dispatchers.IO) {
                val r = NetProbe.detect(host)
                buildString {
                    r.error?.let { appendLine(it) }
                    appendLine("Host: ${r.host} (${r.resolved ?: "-"})")
                    appendLine("Ping: ${if (r.reachable) "OK ${r.pingMs} ms" else "tidak menjawab"}")
                    r.ports.forEach { p ->
                        appendLine("Port ${p.port}: ${if (p.open) "TERBUKA" else "tertutup"}")
                    }
                    appendLine()
                    appendLine(NetProbe.httpFingerprint(host))
                }
            }
            busy = false
        }
    }) { Text("JALANKAN DIAGNOSTIK") }
    OutputCard(output)
}
