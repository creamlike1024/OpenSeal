package org.openseal.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Refresh
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.CardKeySlot
import org.openseal.app.core.CardRead
import org.openseal.app.core.Input
import org.openseal.app.errorText

@Composable
fun CardScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    var read by remember { mutableStateOf<CardRead?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    var importing by remember { mutableStateOf<Input?>(null) }

    fun load() {
        if (busy) return
        busy = true
        error = null
        scope.launch {
            runCatching { app.client.readCard() }
                .onSuccess { read = it; app.refreshKeys() }
                .onFailure { error = errorText(it) }
            busy = false
        }
    }

    // Read whenever a card is plugged in; forget it when it is pulled out.
    LaunchedEffect(app.cardAttached, app.cardEvents) {
        if (app.cardAttached) load() else { read = null; error = null }
    }

    ScreenScaffold(
        "智能卡",
        actions = { if (app.cardAttached) IconButton(onClick = ::load, enabled = !busy) { Icon(Icons.Outlined.Refresh, "重新读取") } },
    ) { pad ->
        val r = read
        when {
            !app.cardAttached -> Placeholder(Modifier.padding(pad))
            r == null -> Box(Modifier.fillMaxSize().padding(pad).padding(32.dp), contentAlignment = Alignment.Center) {
                if (error != null) Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(error!!, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.height(16.dp))
                    FilledTonalButton(onClick = ::load) { Text("重试") }
                } else Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator()
                    Spacer(Modifier.height(16.dp))
                    Text("正在读取智能卡…", color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            else -> FormColumn(pad) { CardDetails(r, nav, onImport = { scope.launch { app.platform.pickFile()?.let { importing = Input.File(it) } } }) }
        }
    }
    importing?.let { input ->
        ImportFlow(input, onDone = { importing = null; load() }, onCancel = { importing = null })
    }
}

@Composable
private fun Placeholder(modifier: Modifier) {
    Column(
        modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(AppIcons.Usb, null, Modifier.size(64.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text("插入 OpenPGP 智能卡", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "通过 USB 连接 YubiKey、Nitrokey 等 OpenPGP 令牌或读卡器。插入后会自动读取。",
            textAlign = TextAlign.Center,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

private val slotNames = mapOf("sign" to "签名", "decrypt" to "加密", "auth" to "认证")
private val touchNames = mapOf("off" to "无需触摸", "on" to "需要触摸", "fixed" to "需要触摸（固定）", "cached" to "需要触摸（15 秒内免触摸）", "cached_fixed" to "需要触摸（缓存，固定）")

@Composable
private fun CardDetails(r: CardRead, nav: NavController, onImport: () -> Unit) {
    val app = LocalApp.current
    val c = r.card
    Card(
        Modifier.fillMaxWidth().padding(top = 8.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
    ) {
        Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(AppIcons.Usb, null, Modifier.size(40.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
            Spacer(Modifier.width(16.dp))
            Column {
                Text(c.manufacturer, style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
                Text("序列号 ${c.serial} · OpenPGP ${c.version}", color = MaterialTheme.colorScheme.onPrimaryContainer)
                c.cardholder?.takeIf { it.isNotBlank() }?.let {
                    Text("持卡人：$it", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer)
                }
            }
        }
    }

    SectionTitle("密钥")
    if (r.keys.isNotEmpty()) {
        r.keys.forEach { k -> KeyRow(k, onClick = { nav.navigate(KeyDetailRoute(k.fingerprint)) }) }
        Text(
            "签名和解密时会使用这张卡，并询问 PIN。",
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    } else if (c.keys.any { it.present }) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text("本机没有这张卡对应的公钥", style = MaterialTheme.typography.titleSmall)
                Text(
                    "卡上只保存私钥。导入对应的公钥后，就可以用这张卡签名和解密。",
                    style = MaterialTheme.typography.bodyMedium,
                )
                c.url?.takeIf { it.isNotBlank() }?.let { url ->
                    Spacer(Modifier.height(8.dp))
                    Text("卡上记录的公钥地址：", style = MaterialTheme.typography.bodySmall)
                    Text(url, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                }
                Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(onClick = onImport) { Text("导入公钥") }
                    c.url?.takeIf { it.isNotBlank() }?.let { url ->
                        androidx.compose.material3.TextButton(onClick = { app.platform.copyToClipboard("公钥地址", url); app.toast("已复制") }) { Text("复制地址") }
                    }
                }
            }
        }
    } else {
        Text("这张卡上还没有密钥。", color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    SectionTitle("卡上的密钥槽")
    c.keys.forEachIndexed { i, s ->
        if (i > 0) HorizontalDivider()
        SlotRow(s)
    }

    SectionTitle("PIN")
    RetryRow("PIN", c.pinRetries, "签名和解密时使用")
    RetryRow("管理员 PIN", c.adminRetries, "管理卡片时使用")
    if (c.resetRetries > 0) RetryRow("重置码", c.resetRetries, "用于解锁 PIN")
    Spacer(Modifier.height(8.dp))
    Text("签名次数：${c.signatureCounter}", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun SlotRow(s: CardKeySlot) {
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(slotNames[s.slot] ?: s.slot, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.width(56.dp))
            Text(if (s.present) s.algorithm else "空", style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f),
                color = if (s.present) Color.Unspecified else MaterialTheme.colorScheme.onSurfaceVariant)
            if (s.present && s.origin == "generated") SmallBadge("卡上生成")
        }
        if (s.present) {
            s.fingerprint?.let {
                Text(
                    it.chunked(4).joinToString(" "),
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            s.touch?.let { touchNames[it] }?.let {
                Text(it, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
private fun RetryRow(label: String, retries: Int, hint: String) {
    val color = when {
        retries == 0 -> MaterialTheme.colorScheme.error
        retries == 1 -> StatusColors.warn()
        else -> Color.Unspecified
    }
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.bodyLarge)
            Text(hint, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        Text(if (retries == 0) "已锁定" else "剩余 $retries 次", color = color, style = MaterialTheme.typography.bodyMedium)
    }
}
