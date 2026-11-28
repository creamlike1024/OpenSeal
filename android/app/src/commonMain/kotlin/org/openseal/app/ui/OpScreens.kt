@file:OptIn(ExperimentalMaterial3Api::class)

package org.openseal.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Close
import androidx.compose.material.icons.outlined.Info
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.FileRef
import org.openseal.app.core.Input
import org.openseal.app.core.Inspection
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SigResult
import org.openseal.app.errorText

private val pgpExtensions = listOf(".gpg", ".pgp", ".asc", ".sig")

private fun stripPgpExt(name: String): String? =
    pgpExtensions.firstOrNull { name.endsWith(it, ignoreCase = true) && name.length > it.length }?.let { name.dropLast(it.length) }

/** The user's default key for an operation: the first usable own key. */
private fun defaultOwnKey(keys: List<KeyInfo>, encrypt: Boolean): KeyInfo? =
    keys.firstOrNull { it.hasSecret && it.usable && (if (encrypt) it.canEncrypt else it.canSign) }

@Composable
private fun InfoCard(text: String, action: String? = null, onAction: () -> Unit = {}) {
    Card(
        Modifier.fillMaxWidth().padding(top = 12.dp),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer),
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(Icons.Outlined.Info, null, tint = MaterialTheme.colorScheme.onSecondaryContainer)
            Spacer(Modifier.width(12.dp))
            Text(text, Modifier.weight(1f), color = MaterialTheme.colorScheme.onSecondaryContainer, style = MaterialTheme.typography.bodyMedium)
            if (action != null) TextButton(onClick = onAction) { Text(action) }
        }
    }
}

/** A row choosing one own key, opening a picker when there are several. */
@Composable
private fun OwnKeySelector(label: String, keys: List<KeyInfo>, selected: KeyInfo?, onSelect: (KeyInfo) -> Unit) {
    var picking by remember { mutableStateOf(false) }
    if (selected == null) {
        Text("没有可用的私钥", color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(vertical = 8.dp))
        return
    }
    Card(onClick = { if (keys.size > 1) picking = true }, modifier = Modifier.fillMaxWidth()) {
        KeyRow(selected, onClick = null, trailing = { if (keys.size > 1) TextButton(onClick = { picking = true }) { Text("更换") } })
    }
    if (picking) KeyPickerSheet(label, keys, setOf(selected.fingerprint), multi = false, onDismiss = { picking = false }) { s ->
        picking = false
        keys.firstOrNull { it.fingerprint in s }?.let(onSelect)
    }
}

// ---- Encrypt ----

@Composable
fun EncryptScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val keys by app.keys.collectAsState()
    val input = rememberInputState(remember { app.takePending() })
    val self = remember(keys) { defaultOwnKey(keys, encrypt = true) }
    val recipients = remember { mutableStateListOf<String>().apply { addAll(app.pendingRecipients.orEmpty()); app.pendingRecipients = null } }
    var toSelf by remember { mutableStateOf(true) }
    var usePassword by remember { mutableStateOf(false) }
    var password by remember { mutableStateOf("") }
    var password2 by remember { mutableStateOf("") }
    val signers = keys.filter { it.hasSecret && it.usable && it.canSign }
    var signerFpr by remember { mutableStateOf<String?>(null) }
    val signer = signers.firstOrNull { it.fingerprint == signerFpr } ?: signers.firstOrNull()
    var sign by remember { mutableStateOf(true) }
    var armor by remember { mutableStateOf(false) }
    var picking by remember { mutableStateOf(false) }
    var askPass by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<FileRef?>(null) }
    var outText by remember { mutableStateOf<String?>(null) }

    val finalRecipients = (recipients + listOfNotNull(self?.fingerprint?.takeIf { toSelf })).distinct()
    val passwordOk = !usePassword || (password.isNotEmpty() && password == password2)
    val canRun = input.current != null && (finalRecipients.isNotEmpty() || (usePassword && password.isNotEmpty())) && passwordOk &&
        (!sign || signer != null)

    fun run(signerPass: String?) {
        val src = input.current ?: return
        busy = true
        scope.launch {
            try {
                val textOut = input.textMode
                val dest = if (textOut) null else {
                    val f = (src as Input.File).ref
                    app.platform.createFile(f.name + if (armor) ".asc" else ".gpg") ?: return@launch
                }
                val t = app.client.encrypt(
                    src, dest, finalRecipients, password.takeIf { usePassword },
                    signer?.fingerprint?.takeIf { sign }, signerPass, armor = armor || textOut,
                )
                saved = dest; outText = t
            } catch (e: Exception) {
                app.toast(errorText(e))
            } finally {
                busy = false
            }
        }
    }

    ScreenScaffold("加密", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle("要加密的内容")
            InputPicker(input, "要加密的文本", onChanged = { saved = null; outText = null })

            SectionTitle("收件人")
            Text("只有这些密钥的主人能解密。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (self != null) SettingSwitch("也加密给自己", "${self.displayName}：以后你自己也能打开", toSelf) { toSelf = it }
            recipients.mapNotNull { app.key(it) }.forEach { k ->
                KeyRow(k, onClick = null, trailing = {
                    IconButton(onClick = { recipients.remove(k.fingerprint) }) { Icon(Icons.Outlined.Close, "移除") }
                })
            }
            OutlinedButton(onClick = { picking = true }, modifier = Modifier.padding(top = 4.dp)) {
                Icon(Icons.Outlined.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("添加收件人")
            }

            SectionTitle("选项")
            SettingSwitch("同时用密码加密", "知道密码的人无需密钥也能解密", usePassword) { usePassword = it }
            if (usePassword) {
                PasswordField(password, { password = it }, "密码")
                Spacer(Modifier.height(8.dp))
                val mismatch = password2.isNotEmpty() && password != password2
                PasswordField(password2, { password2 = it }, "确认密码", isError = mismatch, supporting = if (mismatch) "两次输入不一致" else null)
            }
            SettingSwitch("签名", "让收件人确认是你发送的，且未被修改", sign && signer != null, enabled = signer != null) { sign = it }
            if (sign && signer != null) OwnKeySelector("签名密钥", signers, signer) { signerFpr = it.fingerprint }
            if (!input.textMode) SettingSwitch("文本格式（ASCII armor）", "输出 .asc，可以粘贴到邮件或聊天中", armor) { armor = it }

            BusyButton("加密", busy, canRun) {
                if (sign && signer != null && signer.isProtected) askPass = true else run(null)
            }
            saved?.let { SavedFileCard(it, "已加密并保存") }
            outText?.let { OutputTextCard("加密结果", it) }
        }
    }

    if (picking) KeyPickerSheet(
        "选择收件人",
        keys.filter { it.canEncrypt && it.usable && it.fingerprint != self?.fingerprint },
        recipients.toSet(), multi = true,
        onDismiss = { picking = false },
    ) { s -> picking = false; recipients.clear(); recipients.addAll(s) }
    if (askPass && signer != null) PassphraseDialog(signer, "签名", onDismiss = { askPass = false }) { askPass = false; run(it) }
}

// ---- Decrypt ----

/** Inspects an input whenever it changes (debounced for typed text). */
@Composable
private fun rememberInspection(input: InputState): Inspection? {
    val app = LocalApp.current
    var ins by remember { mutableStateOf<Inspection?>(null) }
    val current = input.current
    LaunchedEffect(current) {
        ins = null
        if (current == null) return@LaunchedEffect
        if (current is Input.Text) delay(300)
        ins = runCatching { app.client.inspect(current) }.getOrNull()
    }
    return ins
}

@Composable
fun DecryptScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val input = rememberInputState(remember { app.takePending() })
    val ins = rememberInspection(input)
    var askKey by remember { mutableStateOf<KeyInfo?>(null) }
    var askPassword by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<FileRef?>(null) }
    var outText by remember { mutableStateOf<String?>(null) }
    var sig by remember { mutableStateOf<SigResult?>(null) }

    val mine = ins?.recipients.orEmpty().filter { it.hasSecret }.mapNotNull { app.key(it.fingerprint) }

    fun run(key: KeyInfo?, passphrase: String?, password: String?) {
        val src = input.current ?: return
        busy = true
        scope.launch {
            try {
                val dest = if (src is Input.File) {
                    app.platform.createFile(stripPgpExt(src.ref.name) ?: (src.ref.name + ".decrypted")) ?: return@launch
                } else null
                val r = app.client.decrypt(src, dest, key?.fingerprint, passphrase, password)
                saved = dest; outText = r.text; sig = r.result?.signature
            } catch (e: Exception) {
                app.toast(errorText(e))
            } finally {
                busy = false
            }
        }
    }

    fun start() {
        val i = ins ?: return
        val k = mine.firstOrNull()
        when {
            k != null && k.isProtected -> askKey = k
            k != null -> run(k, null, null)
            i.symmetric -> askPassword = true
            i.recipients.any { it.hidden } -> run(null, null, null)
            else -> app.toast("这条消息不是加密给你的任何密钥的")
        }
    }

    ScreenScaffold("解密", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle("加密的内容")
            InputPicker(input, "粘贴加密的消息", "-----BEGIN PGP MESSAGE-----", onChanged = { saved = null; outText = null; sig = null })

            when (ins?.kind) {
                null, "encrypted" -> {}
                "signed", "cleartext", "signature" -> InfoCard("这是签名数据，不是加密消息。", "去验证") {
                    app.pendingInput = input.current; nav.navigate(VerifyRoute) { popUpTo<DecryptRoute> { inclusive = true } }
                }
                "public_key", "secret_key" -> InfoCard("这是一个密钥文件。", "去导入") { nav.goTab(KeysRoute) }
                else -> InfoCard("没有识别出 OpenPGP 加密数据。")
            }

            if (ins?.kind == "encrypted") {
                SectionTitle("加密给")
                ins.recipients.forEach { r ->
                    val k = app.key(r.fingerprint)
                    if (k != null) KeyRow(k, onClick = null, trailing = { if (k.hasSecret) SmallBadge("你的密钥") })
                    else ListItem(
                        leadingContent = { Icon(Icons.Outlined.Lock, null) },
                        headlineContent = { Text(if (r.hidden) "隐藏的收件人" else "未知密钥") },
                        supportingContent = { if (!r.hidden) Text("密钥 ID ${r.keyId.chunked(4).joinToString(" ")}") },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
                if (ins.symmetric) ListItem(
                    leadingContent = { Icon(AppIcons.Key, null) },
                    headlineContent = { Text("密码") },
                    supportingContent = { Text("可以用密码解密") },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (mine.isEmpty() && !ins.symmetric && ins.recipients.none { it.hidden }) {
                    InfoCard("你没有能解密这条消息的私钥。")
                }
            }

            BusyButton("解密", busy, ins?.kind == "encrypted") { start() }
            sig?.let { SignatureCard(it) }
            saved?.let { SavedFileCard(it, "已解密并保存") }
            outText?.let { OutputTextCard("解密结果", it, sensitive = true) }
        }
    }

    askKey?.let { k -> PassphraseDialog(k, "解密", onDismiss = { askKey = null }) { p -> askKey = null; run(k, p, null) } }
    if (askPassword) TextPromptDialog("输入密码", "加密时设置的密码", "解密", password = true, onDismiss = { askPassword = false }) {
        askPassword = false; run(null, null, it)
    }
}

// ---- Sign ----

@Composable
fun SignScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val keys by app.keys.collectAsState()
    val input = rememberInputState(remember { app.takePending() })
    val signers = keys.filter { it.hasSecret && it.usable && it.canSign }
    var signerFpr by remember { mutableStateOf<String?>(null) }
    val signer = signers.firstOrNull { it.fingerprint == signerFpr } ?: signers.firstOrNull()
    var detached by remember { mutableStateOf(true) }
    var armor by remember { mutableStateOf(true) }
    var askPass by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<FileRef?>(null) }
    var outText by remember { mutableStateOf<String?>(null) }

    fun run(pass: String?) {
        val src = input.current ?: return
        val s = signer ?: return
        busy = true
        scope.launch {
            try {
                if (src is Input.File) {
                    val ext = if (detached) (if (armor) ".asc" else ".sig") else (if (armor) ".asc" else ".gpg")
                    val dest = app.platform.createFile(src.ref.name + ext) ?: return@launch
                    app.client.sign(src, dest, s.fingerprint, pass, if (detached) "detached" else "inline", armor)
                    saved = dest
                } else {
                    outText = app.client.sign(src, null, s.fingerprint, pass, "cleartext", true)
                }
            } catch (e: Exception) {
                app.toast(errorText(e))
            } finally {
                busy = false
            }
        }
    }

    ScreenScaffold("签名", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle("要签名的内容")
            InputPicker(input, "要签名的文本", onChanged = { saved = null; outText = null })

            SectionTitle("签名密钥")
            OwnKeySelector("签名密钥", signers, signer) { signerFpr = it.fingerprint }
            if (signer == null) TextButton(onClick = { nav.navigate(CreateKeyRoute) }) { Text("创建密钥") }

            if (!input.textMode) {
                SectionTitle("签名方式")
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    SegmentedButton(detached, { detached = true }, SegmentedButtonDefaults.itemShape(0, 2)) { Text("单独的签名文件") }
                    SegmentedButton(!detached, { detached = false }, SegmentedButtonDefaults.itemShape(1, 2)) { Text("签名并打包") }
                }
                Text(
                    if (detached) "原文件保持不变，另存一个签名文件，验证时两个文件一起提供。"
                    else "把原文件和签名打包成一个文件，对方验证后可以取出原文件。",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
                SettingSwitch("文本格式（ASCII armor）", null, armor) { armor = it }
            } else {
                InfoCard("文本会生成明文签名：原文保持可读，签名附在后面。")
            }

            BusyButton("签名", busy, input.current != null && signer != null) {
                if (signer?.isProtected == true) askPass = true else run(null)
            }
            saved?.let { SavedFileCard(it, "签名已保存") }
            outText?.let { OutputTextCard("签名后的文本", it) }
        }
    }
    if (askPass && signer != null) PassphraseDialog(signer, "签名", onDismiss = { askPass = false }) { askPass = false; run(it) }
}

// ---- Verify ----

@Composable
fun VerifyScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val input = rememberInputState(remember { app.takePending() })
    val data = rememberInputState(null)
    val ins = rememberInspection(input)
    var busy by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<SigResult?>(null) }
    var content by remember { mutableStateOf<String?>(null) }
    var saved by remember { mutableStateOf<FileRef?>(null) }

    val detached = ins?.kind == "signature"
    val inline = ins?.kind == "signed" || ins?.kind == "cleartext"

    fun reset() { result = null; content = null; saved = null }

    fun verify() {
        val src = input.current ?: return
        busy = true
        scope.launch {
            try {
                if (detached) {
                    result = app.client.verifyDetached(data.current ?: return@launch, src)
                } else {
                    val r = app.client.verifyInline(src, null, discard = src is Input.File)
                    result = r.result; content = r.text
                }
            } catch (e: Exception) {
                app.toast(errorText(e))
            } finally {
                busy = false
            }
        }
    }

    fun saveContent() {
        val src = input.current as? Input.File ?: return
        scope.launch {
            try {
                val dest = app.platform.createFile(stripPgpExt(src.ref.name) ?: (src.ref.name + ".out")) ?: return@launch
                val r = app.client.verifyInline(src, dest, discard = false)
                result = r.result; saved = dest
            } catch (e: Exception) {
                app.toast(errorText(e))
            }
        }
    }

    ScreenScaffold("验证签名", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle("签名")
            InputPicker(input, "粘贴签名过的消息或签名", "-----BEGIN PGP SIGNED MESSAGE-----", onChanged = ::reset)

            when (ins?.kind) {
                null, "signature", "signed", "cleartext" -> {}
                "encrypted" -> InfoCard("这是加密消息。", "去解密") {
                    app.pendingInput = input.current; nav.navigate(DecryptRoute) { popUpTo<VerifyRoute> { inclusive = true } }
                }
                else -> InfoCard("没有识别出 OpenPGP 签名。")
            }

            if (detached) {
                SectionTitle("被签名的原文件")
                Text("这是单独的签名，还需要它所签名的原始内容。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                InputPicker(data, "原始文本", onChanged = ::reset)
            }

            BusyButton("验证", busy, (detached && data.current != null) || inline) { verify() }
            result?.let { SignatureCard(it) }
            content?.let { OutputTextCard("签名的内容", it) }
            if (result != null && inline && input.current is Input.File && saved == null) {
                FilledTonalButton(onClick = ::saveContent, modifier = Modifier.padding(top = 12.dp)) { Text("取出并保存原文件") }
            }
            saved?.let { SavedFileCard(it) }
        }
    }
}
