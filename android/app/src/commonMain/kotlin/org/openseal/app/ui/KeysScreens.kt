@file:OptIn(ExperimentalMaterial3Api::class)

package org.openseal.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Add
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.MoreVert
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.ImportResult
import org.openseal.app.core.Input
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SubkeyInfo
import org.openseal.app.errorText

// ---- Key list ----

@Composable
fun KeysScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val keys by app.keys.collectAsState()
    var query by remember { mutableStateOf("") }
    var addSheet by remember { mutableStateOf(false) }
    var importing by remember { mutableStateOf<Input?>(null) }

    val filtered = remember(keys, query) {
        val q = query.trim().lowercase()
        if (q.isEmpty()) keys else keys.filter { k ->
            k.fingerprint.lowercase().contains(q.replace(" ", "")) ||
                k.userIds.any { it.raw.lowercase().contains(q) }
        }
    }
    val mine = filtered.filter { it.isOwn }
    val others = filtered.filter { !it.isOwn }

    ScreenScaffold(
        "密钥",
        fab = {
            ExtendedFloatingActionButton(
                onClick = { addSheet = true },
                icon = { Icon(Icons.Outlined.Add, null) },
                text = { Text("添加") },
            )
        },
    ) { pad ->
        if (app.keysLoaded && keys.isEmpty()) {
            EmptyKeys(Modifier.padding(pad), onCreate = { nav.navigate(CreateKeyRoute) }, onImport = { addSheet = true })
        } else {
            LazyColumn(Modifier.fillMaxSize().padding(pad), contentPadding = PaddingValues(bottom = 96.dp)) {
                if (keys.size > 4) item {
                    OutlinedTextField(
                        query, { query = it },
                        modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 8.dp),
                        placeholder = { Text("搜索姓名、邮箱或指纹") },
                        leadingIcon = { Icon(Icons.Outlined.Search, null) },
                        singleLine = true,
                        shape = RoundedCornerShape(28.dp),
                    )
                }
                if (mine.isNotEmpty()) {
                    item { SectionTitle("我的密钥", Modifier.padding(horizontal = 16.dp)) }
                    items(mine, key = { it.fingerprint }) { k -> KeyRow(k, { nav.navigate(KeyDetailRoute(k.fingerprint)) }) }
                }
                if (others.isNotEmpty()) {
                    item { SectionTitle("联系人的公钥", Modifier.padding(horizontal = 16.dp)) }
                    items(others, key = { it.fingerprint }) { k -> KeyRow(k, { nav.navigate(KeyDetailRoute(k.fingerprint)) }) }
                }
                if (filtered.isEmpty() && query.isNotBlank()) item {
                    Text("没有匹配的密钥", Modifier.fillMaxWidth().padding(32.dp), textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    if (addSheet) {
        ModalBottomSheet(onDismissRequest = { addSheet = false }) {
            Column(Modifier.padding(bottom = 24.dp)) {
                SheetItem(AppIcons.Key, "创建新密钥", "生成你自己的密钥对") {
                    addSheet = false; nav.navigate(CreateKeyRoute)
                }
                SheetItem(AppIcons.InsertDriveFile, "从文件导入", ".asc、.gpg、.pgp 等公钥或私钥文件") {
                    addSheet = false
                    scope.launch { app.platform.pickFile()?.let { importing = Input.File(it) } }
                }
                SheetItem(Icons.Outlined.Search, "在线查找", "按邮箱或指纹查找联系人的公钥") {
                    addSheet = false; nav.navigate(LookupRoute())
                }
                SheetItem(AppIcons.ContentPaste, "从剪贴板导入", "粘贴 ASCII 格式的密钥") {
                    addSheet = false
                    val t = app.platform.readClipboard()
                    if (t.isNullOrBlank()) app.toast("剪贴板为空") else importing = Input.Text(t)
                }
            }
        }
    }
    importing?.let { input -> ImportFlow(input, onDone = { importing = null }, onCancel = { importing = null }) }
}

@Composable
private fun SheetItem(icon: androidx.compose.ui.graphics.vector.ImageVector, title: String, subtitle: String, onClick: () -> Unit) {
    ListItem(
        modifier = Modifier.clickable(onClick = onClick).padding(horizontal = 8.dp),
        leadingContent = { Icon(icon, null) },
        headlineContent = { Text(title) },
        supportingContent = { Text(subtitle) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

@Composable
private fun EmptyKeys(modifier: Modifier, onCreate: () -> Unit, onImport: () -> Unit) {
    Column(
        modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(AppIcons.VpnKey, null, Modifier.size(64.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text("还没有密钥", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "创建自己的密钥来签名和接收加密文件；导入联系人的公钥来给他们加密、验证他们的签名。",
            textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        FilledTonalButton(onClick = onCreate) { Text("创建密钥") }
        TextButton(onClick = onImport) { Text("导入密钥") }
    }
}

// ---- Import ----

/** Imports an input and reports what was added. */
@Composable
fun ImportFlow(input: Input, onDone: () -> Unit, onCancel: () -> Unit) {
    val app = LocalApp.current
    var results by remember { mutableStateOf<List<ImportResult>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(input) {
        runCatching { app.client.importKeys(input) }
            .onSuccess { results = it; app.refreshKeys() }
            .onFailure { error = errorText(it) }
    }
    AlertDialog(
        onDismissRequest = { if (results != null || error != null) onDone() },
        icon = { Icon(AppIcons.VpnKey, null) },
        title = { Text(if (error != null) "导入失败" else if (results == null) "正在导入…" else "导入完成") },
        text = {
            when {
                error != null -> Text(error!!)
                results == null -> Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
                else -> Column {
                    results!!.forEach { r ->
                        Row(Modifier.padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
                            KeyAvatar(r.key, 32)
                            Spacer(Modifier.width(12.dp))
                            Column(Modifier.weight(1f)) {
                                Text(r.key.displayName, style = MaterialTheme.typography.bodyLarge)
                                Text(
                                    when (r.status) {
                                        "new" -> if (r.key.hasSecret) "新的私钥" else "新的公钥"
                                        "updated" -> "已更新"
                                        "secret_added" -> "已添加私钥"
                                        else -> "已存在，未改变"
                                    },
                                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                        }
                    }
                }
            }
        },
        confirmButton = {
            if (results != null || error != null) TextButton(onClick = onDone) { Text("好") }
        },
        dismissButton = { if (results == null && error == null) TextButton(onClick = onCancel) { Text("取消") } },
    )
}

// ---- Key detail ----

private fun KeyInfo.fileBase(): String =
    (email.substringBefore('@').ifBlank { displayName }).replace(Regex("[^\\p{L}\\p{N}._-]+"), "_") + "_" + shortId

@Composable
fun KeyDetailScreen(nav: NavController, fingerprint: String) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val keys by app.keys.collectAsState()
    val key = keys.firstOrNull { it.fingerprint == fingerprint }
    var menu by remember { mutableStateOf(false) }
    var confirmDelete by remember { mutableStateOf(false) }
    var confirmDeleteSecret by remember { mutableStateOf(false) }
    var confirmBackup by remember { mutableStateOf(false) }
    var changePass by remember { mutableStateOf(false) }
    var toCard by remember { mutableStateOf(false) }
    var changeExpiry by remember { mutableStateOf(false) }
    var addUid by remember { mutableStateOf(false) }
    var uidMenu by remember { mutableStateOf<org.openseal.app.core.UserId?>(null) }
    var confirmRevokeUid by remember { mutableStateOf<org.openseal.app.core.UserId?>(null) }
    var revokeKey by remember { mutableStateOf(false) }
    var revCert by remember { mutableStateOf(false) }
    val unlocker = rememberUnlocker()

    if (key == null) {
        LaunchedEffect(Unit) { if (app.keysLoaded) nav.popBackStack() }
        return
    }

    val manage = key.canCertify && !key.revoked

    /** Runs a certification with the key's primary secret, then shows the key as it is. */
    fun certify(purpose: String, done: String, op: suspend (org.openseal.app.core.Unlock) -> Unit) {
        unlocker.start(key, key.certifyUnlockKind, purpose) { u ->
            op(u)
            app.refreshKeys()
            app.toast(done)
        }
    }

    fun exportTo(secret: Boolean) {
        scope.launch {
            val name = key.fileBase() + if (secret) "_SECRET.asc" else ".asc"
            val ref = app.platform.createFile(name) ?: return@launch
            runCatching { app.platform.writeText(ref, app.client.exportKey(key.fingerprint, secret)) }
                .onSuccess { app.toast("已保存 ${ref.name}") }
                .onFailure { app.toast(errorText(it)) }
        }
    }

    ScreenScaffold(
        "密钥详情",
        onBack = { nav.popBackStack() },
        actions = {
            IconButton(onClick = { menu = true }) { Icon(Icons.Outlined.MoreVert, "更多") }
            DropdownMenu(menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(text = { Text("从网络更新") }, onClick = { menu = false; nav.navigate(LookupRoute(key.fingerprint)) })
                if (key.canCertify && !key.revoked) {
                    DropdownMenuItem(text = { Text("修改有效期") }, onClick = { menu = false; changeExpiry = true })
                }
                if (key.hasSecret && key.version == 4) {
                    DropdownMenuItem(text = { Text("移到智能卡") }, onClick = { menu = false; toCard = true })
                }
                if (key.hasSecret && key.subkeys.none { it.onCard }) {
                    DropdownMenuItem(text = { Text(if (key.isProtected) "修改密码" else "设置密码") }, onClick = { menu = false; changePass = true })
                    DropdownMenuItem(text = { Text("仅删除私钥") }, onClick = { menu = false; confirmDeleteSecret = true })
                }
                if (manage) {
                    DropdownMenuItem(text = { Text("生成吊销证书") }, onClick = { menu = false; revCert = true })
                    DropdownMenuItem(text = { Text("吊销密钥", color = MaterialTheme.colorScheme.error) }, onClick = { menu = false; revokeKey = true })
                }
                DropdownMenuItem(text = { Text("删除密钥", color = MaterialTheme.colorScheme.error) }, onClick = { menu = false; confirmDelete = true })
            }
        },
    ) { pad ->
        FormColumn(pad) {
            Row(Modifier.padding(vertical = 8.dp), verticalAlignment = Alignment.CenterVertically) {
                KeyAvatar(key, 64)
                Spacer(Modifier.width(16.dp))
                Column(Modifier.weight(1f)) {
                    Text(key.displayName, style = MaterialTheme.typography.headlineSmall)
                    if (key.email.isNotBlank()) Text(key.email, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    Spacer(Modifier.height(6.dp))
                    KeyStatusBadges(key)
                }
            }

            Card(Modifier.fillMaxWidth().padding(top = 12.dp)) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) {
                        Text("指纹", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(4.dp))
                        Text(formatFingerprint(key.fingerprint), style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
                    }
                    IconButton(onClick = { app.platform.copyToClipboard("指纹", key.fingerprint); app.toast("指纹已复制") }) {
                        Icon(AppIcons.ContentCopy, "复制指纹")
                    }
                }
            }

            Row(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = { scope.launch { runCatching { app.client.exportKey(key.fingerprint, false) }.onSuccess { app.platform.shareText(it, "${key.displayName} 的公钥") }.onFailure { app.toast(errorText(it)) } } },
                    modifier = Modifier.weight(1f),
                ) { Icon(Icons.Outlined.Share, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("分享公钥") }
                OutlinedButton(onClick = { exportTo(false) }, modifier = Modifier.weight(1f)) {
                    Icon(AppIcons.Save, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("保存公钥")
                }
            }
            Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (key.canEncrypt && key.usable) OutlinedButton(
                    onClick = { app.pendingRecipients = listOf(key.fingerprint); nav.navigate(EncryptRoute) },
                    modifier = Modifier.weight(1f),
                ) { Icon(Icons.Outlined.Lock, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("加密给它") }
                if (key.hasSecret) OutlinedButton(onClick = { confirmBackup = true }, modifier = Modifier.weight(1f)) {
                    Icon(AppIcons.Key, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("备份私钥")
                }
            }

            SectionTitle("信息")
            InfoRow("算法", key.algorithm)
            InfoRow("密钥 ID", key.keyId.chunked(4).joinToString(" "))
            InfoRow("创建于", app.platform.formatDate(key.created))
            InfoRow("有效期至", if (key.expires == 0L) "永不过期" else app.platform.formatDate(key.expires))
            InfoRow("格式", "OpenPGP v${key.version}")
            if (key.isOwn) InfoRow(
                "私钥保护",
                if (key.onCard) "在智能卡上" + (key.cardSerial?.let { "（序列号 $it）" } ?: "")
                else if (key.isProtected) "有密码" else "无密码（不安全）",
            )

            if (key.userIds.isNotEmpty()) {
                SectionTitle("用户 ID")
                key.userIds.forEach { u ->
                    ListItem(
                        modifier = if (manage && !u.revoked) Modifier.clickable { uidMenu = u } else Modifier,
                        headlineContent = { Text(u.name.ifBlank { u.email.ifBlank { u.raw } }) },
                        supportingContent = if (u.name.isNotBlank() && (u.email.isNotBlank() || !u.comment.isNullOrBlank())) {
                            { Text(listOfNotNull(u.email.takeIf { it.isNotBlank() }, u.comment?.takeIf { it.isNotBlank() }).joinToString(" · ")) }
                        } else null,
                        trailingContent = {
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (u.primary) SmallBadge("主要")
                                if (u.revoked) SmallBadge("已吊销", MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
            }
            if (manage) TextButton(onClick = { addUid = true }) {
                Icon(Icons.Outlined.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text("添加用户 ID")
            }

            SectionTitle("子密钥")
            key.subkeys.forEachIndexed { i, s ->
                if (i > 0) HorizontalDivider()
                SubkeyRow(s, primary = i == 0)
            }
        }
    }

    if (confirmDelete) ConfirmDialog(
        title = "删除密钥？",
        text = if (key.hasSecret) "这会删除 ${key.displayName} 的私钥和公钥。没有备份的话，用它加密的文件将永远无法解密。"
        else "将从密钥库中删除 ${key.displayName} 的公钥。",
        confirm = "删除", destructive = true,
        onDismiss = { confirmDelete = false },
        onConfirm = {
            confirmDelete = false
            scope.launch {
                runCatching { app.client.deleteKey(key.fingerprint, false) }
                    .onSuccess { app.toast("已删除"); app.refreshKeys(); nav.popBackStack() }
                    .onFailure { app.toast(errorText(it)) }
            }
        },
    )
    if (confirmDeleteSecret) ConfirmDialog(
        title = "删除私钥？",
        text = "保留公钥，但删除私钥。之后不能再用它签名或解密。",
        confirm = "删除私钥", destructive = true,
        onDismiss = { confirmDeleteSecret = false },
        onConfirm = {
            confirmDeleteSecret = false
            scope.launch {
                runCatching { app.client.deleteKey(key.fingerprint, true) }
                    .onSuccess { app.toast("私钥已删除"); app.refreshKeys() }
                    .onFailure { app.toast(errorText(it)) }
            }
        },
    )
    if (confirmBackup) ConfirmDialog(
        title = "备份私钥",
        text = if (key.isProtected) "导出的文件仍受你的密码保护。请把它保存在安全的地方，不要发送给任何人。"
        else "这个私钥没有密码，导出的文件任何人拿到都能使用。建议先设置密码。",
        confirm = "导出",
        onDismiss = { confirmBackup = false },
        onConfirm = { confirmBackup = false; exportTo(true) },
    )
    if (changePass) ChangePassphraseDialog(key, onDismiss = { changePass = false })
    if (addUid) AddUserIdDialog(onDismiss = { addUid = false }) { name, email ->
        addUid = false
        certify("添加用户 ID", "已添加用户 ID") { u -> app.client.addUserId(key.fingerprint, u, name, email) }
    }
    uidMenu?.let { u ->
        AlertDialog(
            onDismissRequest = { uidMenu = null },
            title = { Text(u.raw) },
            text = { Text("其他人更新你的公钥后才会看到这里的修改。") },
            confirmButton = {
                if (!u.primary) TextButton(onClick = {
                    uidMenu = null
                    certify("设为主要用户 ID", "已设为主要用户 ID") { x -> app.client.setPrimaryUserId(key.fingerprint, x, u.raw) }
                }) { Text("设为主要") }
            },
            dismissButton = {
                TextButton(onClick = { uidMenu = null; confirmRevokeUid = u }) { Text("吊销", color = MaterialTheme.colorScheme.error) }
            },
        )
    }
    confirmRevokeUid?.let { u ->
        ConfirmDialog(
            title = "吊销这个用户 ID？",
            text = "「${u.raw}」将被标记为不再有效，这无法撤销。其他人更新你的公钥后，就不会再用这个地址找到它。",
            confirm = "吊销", destructive = true,
            onDismiss = { confirmRevokeUid = null },
            onConfirm = {
                confirmRevokeUid = null
                certify("吊销用户 ID", "已吊销") { x -> app.client.revokeUserId(key.fingerprint, x, u.raw) }
            },
        )
    }
    if (revCert) RevocationDialog(key, certificate = true, onDismiss = { revCert = false }) { reason, text ->
        revCert = false
        scope.launch {
            // Where to keep it first: the certificate is made once unlocked.
            val ref = app.platform.createFile(key.fileBase() + "_REVOKE.asc") ?: return@launch
            certify("生成吊销证书", "吊销证书已保存到 ${ref.name}") { u ->
                app.platform.writeText(ref, app.client.revocationCert(key.fingerprint, u, reason, text))
            }
        }
    }
    if (revokeKey) RevocationDialog(key, certificate = false, onDismiss = { revokeKey = false }) { reason, text ->
        revokeKey = false
        certify("吊销密钥", "密钥已吊销。请分享更新后的公钥") { u -> app.client.revokeKey(key.fingerprint, u, reason, text) }
    }
    if (changeExpiry) ExpiryDialog(key, onDismiss = { changeExpiry = false }) { at ->
        changeExpiry = false
        unlocker.start(key, key.certifyUnlockKind, "修改有效期") { u ->
            app.client.setExpiry(key.fingerprint, u, at)
            app.refreshKeys()
            app.toast(if (at == 0L) "已设为永不过期" else "有效期已改为 ${app.platform.formatDate(at)}")
        }
    }
    UnlockHost(unlocker)
    if (toCard) MoveToCardDialog(key, onDismiss = { toCard = false }) {
        toCard = false
        app.refreshKeys()
        app.toast("已写入智能卡 ${it.card.serial}")
    }
}

@Composable
private fun AddUserIdDialog(onDismiss: () -> Unit, onConfirm: (String, String) -> Unit) {
    var name by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    val emailBad = email.isNotBlank() && !Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(email.trim())
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("添加用户 ID") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("例如给密钥加上新的邮箱地址。", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedTextField(name, { name = it }, label = { Text("姓名") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    email, { email = it }, label = { Text("邮箱") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    isError = emailBad, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(name.trim(), email.trim()) }, enabled = (name.isNotBlank() || email.isNotBlank()) && !emailBad) { Text("添加") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

private val revocationReasons = listOf(
    2 to "私钥可能已泄露",
    1 to "已有新密钥替代",
    3 to "不再使用",
    0 to "不说明原因",
)

/** Asks for a revocation's reason; [certificate] makes one to keep instead of revoking now. */
@Composable
private fun RevocationDialog(key: KeyInfo, certificate: Boolean, onDismiss: () -> Unit, onConfirm: (Int, String) -> Unit) {
    var reason by remember { mutableStateOf(if (certificate) 2 else 3) }
    var ack by remember { mutableStateOf(certificate) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (certificate) "生成吊销证书" else "吊销密钥？") },
        text = {
            Column {
                Text(
                    if (certificate) "吊销证书能在私钥丢失或泄露后宣布这把密钥作废。把它和私钥分开保存好：任何拿到它的人都能吊销你的密钥。"
                    else "吊销后，其他人更新你的公钥就会知道不能再给它加密，也不再信任它之后的签名。吊销无法撤销。",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(8.dp))
                Text("原因", style = MaterialTheme.typography.labelLarge)
                revocationReasons.forEach { (code, label) ->
                    Row(Modifier.fillMaxWidth().clickable { reason = code }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(reason == code, { reason = code })
                        Text(label)
                    }
                }
                if (!certificate) Row(Modifier.fillMaxWidth().clickable { ack = !ack }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(ack, { ack = it })
                    Text("我明白吊销无法撤销")
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(reason, "") }, enabled = ack) {
                Text(if (certificate) "生成并保存" else "吊销", color = if (certificate) Color.Unspecified else MaterialTheme.colorScheme.error)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

/** Chooses a new expiry, counted from today; at 0 for never. */
@Composable
private fun ExpiryDialog(key: KeyInfo, onDismiss: () -> Unit, onConfirm: (Long) -> Unit) {
    val app = LocalApp.current
    val now = remember { app.platform.nowSeconds() }
    // Years from now; 0 for never.
    var choice by remember { mutableStateOf(if (key.expires == 0L) 0 else 2) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text("修改有效期") },
        text = {
            Column {
                Text(
                    "当前：" + (if (key.expires == 0L) "永不过期" else app.platform.formatDate(key.expires)) +
                        if (key.expired) "（已过期）" else "",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(8.dp))
                listOf(0, 1, 2, 5).forEach { y ->
                    Row(Modifier.fillMaxWidth().clickable { choice = y }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(choice == y, { choice = y })
                        Text(if (y == 0) "永不过期" else "$y 年后（${app.platform.formatDate(app.platform.plusYears(now, y))}）")
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    "新的有效期需要让联系人更新你的公钥后才会生效：修改后请重新分享公钥。",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(if (choice == 0) 0L else app.platform.plusYears(now, choice)) }) { Text("修改") } },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

@Composable
private fun InfoRow(label: String, value: String) {
    Row(Modifier.fillMaxWidth().padding(vertical = 6.dp)) {
        Text(label, Modifier.width(96.dp), color = MaterialTheme.colorScheme.onSurfaceVariant, style = MaterialTheme.typography.bodyMedium)
        Text(value, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun SubkeyRow(s: SubkeyInfo, primary: Boolean) {
    val app = LocalApp.current
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(s.algorithm, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                if (primary) SmallBadge("主密钥")
                if (s.canCertify) SmallBadge("认证")
                if (s.canSign) SmallBadge("签名")
                if (s.canEncrypt) SmallBadge("加密")
                if (s.canAuth) SmallBadge("认证登录")
            }
        }
        Text(s.keyId.chunked(4).joinToString(" "), style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), color = MaterialTheme.colorScheme.onSurfaceVariant)
        val status = buildList {
            add("创建 " + app.platform.formatDate(s.created))
            add(if (s.expires == 0L) "永不过期" else "至 " + app.platform.formatDate(s.expires))
            if (s.revoked) add("已吊销") else if (s.expired) add("已过期")
            if (s.onCard) add("私钥在智能卡上")
        }
        Text(status.joinToString(" · "), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
    }
}

@Composable
private fun ChangePassphraseDialog(key: KeyInfo, onDismiss: () -> Unit) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    var old by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val mismatch = confirm.isNotEmpty() && confirm != new
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (key.isProtected) "修改密码" else "设置密码") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (key.isProtected) PasswordField(old, { old = it; error = null }, "当前密码", isError = error != null, supporting = error)
                PasswordField(new, { new = it }, "新密码", supporting = if (new.isEmpty()) "留空将移除密码保护" else null)
                PasswordField(confirm, { confirm = it }, "确认新密码", isError = mismatch, supporting = if (mismatch) "两次输入不一致" else null)
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && confirm == new && (new.isNotEmpty() || key.isProtected),
                onClick = {
                    busy = true
                    scope.launch {
                        runCatching { app.client.changePassphrase(key.fingerprint, old, new) }
                            .onSuccess { app.toast("密码已更新"); app.refreshKeys(); onDismiss() }
                            .onFailure { error = errorText(it) }
                        busy = false
                    }
                },
            ) { Text("保存") }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text("取消") } },
    )
}

// ---- Create key ----

private data class AlgoOption(val id: String, val title: String, val desc: String)

private val algoOptions = listOf(
    AlgoOption("curve25519", "Curve25519（推荐）", "速度快、密钥短，GnuPG 2.2 及以上都支持"),
    AlgoOption("rsa4096", "RSA 4096", "兼容非常老的软件；生成较慢"),
    AlgoOption("rsa3072", "RSA 3072", "兼容老软件"),
    AlgoOption("v6-ed25519", "OpenPGP v6（Ed25519）", "RFC 9580 新格式。GnuPG 暂不支持"),
)

private val expiryOptions = listOf("永不" to 0L, "1 年" to 365L * 86400, "2 年" to 2 * 365L * 86400, "5 年" to 5 * 365L * 86400)

@Composable
fun CreateKeyScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    var name by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var pass by remember { mutableStateOf("") }
    var pass2 by remember { mutableStateOf("") }
    var advanced by remember { mutableStateOf(false) }
    var algo by remember { mutableStateOf("curve25519") }
    var expiry by remember { mutableStateOf(0L) }
    var busy by remember { mutableStateOf(false) }
    var noPassConfirm by remember { mutableStateOf(false) }
    var noPassAck by remember { mutableStateOf(false) }

    val emailBad = email.isNotBlank() && !Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(email.trim())
    val mismatch = pass2.isNotEmpty() && pass != pass2
    val valid = (name.isNotBlank() || email.isNotBlank()) && !emailBad && pass == pass2

    fun generate() {
        busy = true
        scope.launch {
            runCatching { app.client.generate(name.trim(), email.trim(), pass, algo, expiry) }
                .onSuccess { k ->
                    app.refreshKeys()
                    app.toast("密钥已创建")
                    nav.navigate(KeyDetailRoute(k.fingerprint)) { popUpTo<CreateKeyRoute> { inclusive = true } }
                }
                .onFailure { app.toast(errorText(it)) }
            busy = false
        }
    }

    ScreenScaffold("创建密钥", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            Text(
                "其他人会看到这里的姓名和邮箱，用来确认这是你的密钥。",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            OutlinedTextField(
                name, { name = it }, label = { Text("姓名") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                email, { email = it }, label = { Text("邮箱") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                isError = emailBad, supportingText = if (emailBad) { { Text("邮箱格式不正确") } } else null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Next),
            )
            SectionTitle("密码")
            Text(
                "每次签名或解密时都需要这个密码。忘记密码后私钥将无法使用，任何人都无法找回。",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            PasswordField(pass, { pass = it }, "密码", supporting = passwordHint(pass))
            Spacer(Modifier.height(8.dp))
            PasswordField(pass2, { pass2 = it }, "确认密码", isError = mismatch, supporting = if (mismatch) "两次输入不一致" else null)

            ListItem(
                modifier = Modifier.padding(top = 12.dp).clickable { advanced = !advanced },
                headlineContent = { Text("高级选项") },
                supportingContent = { Text("${algoOptions.first { it.id == algo }.title.substringBefore('（')} · 有效期 ${expiryOptions.first { it.second == expiry }.first}") },
                trailingContent = { Icon(if (advanced) AppIcons.ExpandLess else AppIcons.ExpandMore, null) },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            )
            if (advanced) {
                Text("算法", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(start = 16.dp, top = 4.dp))
                algoOptions.forEach { o ->
                    ListItem(
                        modifier = Modifier.clickable { algo = o.id },
                        leadingContent = { RadioButton(algo == o.id, { algo = o.id }) },
                        headlineContent = { Text(o.title) },
                        supportingContent = { Text(o.desc) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
                Text("有效期", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp))
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    expiryOptions.forEachIndexed { i, (label, secs) ->
                        SegmentedButton(expiry == secs, { expiry = secs }, SegmentedButtonDefaults.itemShape(i, expiryOptions.size)) { Text(label) }
                    }
                }
            }

            BusyButton("创建密钥", busy, valid) { if (pass.isEmpty()) noPassConfirm = true else generate() }
            if (busy && algo.startsWith("rsa")) {
                Text("RSA 密钥生成可能需要一些时间…", Modifier.fillMaxWidth().padding(top = 8.dp), textAlign = TextAlign.Center, style = MaterialTheme.typography.bodySmall)
            }
        }
    }

    if (noPassConfirm) ConfirmDialog(
        title = "不设置密码？",
        text = "没有密码时，任何能访问这台设备上应用数据的人都可以使用你的私钥。",
        confirm = "仍然创建",
        onDismiss = { noPassConfirm = false; noPassAck = false },
        onConfirm = { if (noPassAck) { noPassConfirm = false; generate() } },
        extra = {
            Row(Modifier.padding(top = 12.dp).clickable { noPassAck = !noPassAck }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(noPassAck, { noPassAck = it })
                Text("我了解风险")
            }
        },
    )
}

private fun passwordHint(p: String): String? = when {
    p.isEmpty() -> null
    p.length < 8 -> "太短：建议至少 8 位，或使用几个单词组成的短语"
    p.length < 12 -> "还可以；更长会更安全"
    else -> "强度不错"
}

