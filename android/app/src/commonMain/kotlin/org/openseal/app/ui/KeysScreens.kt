@file:OptIn(ExperimentalMaterial3Api::class)

package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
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
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.contentDescription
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
        str(Res.string.tab_keys),
        fab = {
            val addLabel = str(Res.string.action_add)
            ExtendedFloatingActionButton(
                onClick = { addSheet = true },
                // Its text alone is not read out by accessibility services.
                modifier = Modifier.semantics { contentDescription = addLabel },
                icon = { Icon(Icons.Outlined.Add, null) },
                text = { Text(str(Res.string.action_add)) },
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
                        placeholder = { Text(str(Res.string.keys_search_hint)) },
                        leadingIcon = { Icon(Icons.Outlined.Search, null) },
                        singleLine = true,
                        shape = RoundedCornerShape(28.dp),
                    )
                }
                if (mine.isNotEmpty()) {
                    item { SectionTitle(str(Res.string.keys_mine), Modifier.padding(horizontal = 16.dp)) }
                    items(mine, key = { it.fingerprint }) { k -> KeyRow(k, { nav.navigate(KeyDetailRoute(k.fingerprint)) }) }
                }
                if (others.isNotEmpty()) {
                    item { SectionTitle(str(Res.string.keys_contacts), Modifier.padding(horizontal = 16.dp)) }
                    items(others, key = { it.fingerprint }) { k -> KeyRow(k, { nav.navigate(KeyDetailRoute(k.fingerprint)) }) }
                }
                if (filtered.isEmpty() && query.isNotBlank()) item {
                    Text(str(Res.string.keys_no_match), Modifier.fillMaxWidth().padding(32.dp), textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }
    }

    if (addSheet) {
        ModalBottomSheet(onDismissRequest = { addSheet = false }) {
            Column(Modifier.padding(bottom = 24.dp)) {
                SheetItem(AppIcons.Key, str(Res.string.keys_create_new), str(Res.string.keys_create_new_hint)) {
                    addSheet = false; nav.navigate(CreateKeyRoute)
                }
                SheetItem(AppIcons.InsertDriveFile, str(Res.string.keys_import_file), str(Res.string.keys_import_file_hint)) {
                    addSheet = false
                    scope.launch { app.platform.pickFile()?.let { importing = Input.File(it) } }
                }
                SheetItem(Icons.Outlined.Search, str(Res.string.keys_lookup), str(Res.string.keys_lookup_hint)) {
                    addSheet = false; nav.navigate(LookupRoute())
                }
                SheetItem(AppIcons.ContentPaste, str(Res.string.keys_import_clipboard), str(Res.string.keys_import_clipboard_hint)) {
                    addSheet = false
                    val t = app.platform.readClipboard()
                    if (t.isNullOrBlank()) app.toast(str(Res.string.msg_clipboard_empty)) else importing = Input.Text(t)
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
        Text(str(Res.string.keys_empty_title), style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            str(Res.string.keys_empty_text),
            textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        FilledTonalButton(onClick = onCreate) { Text(str(Res.string.action_create_key)) }
        TextButton(onClick = onImport) { Text(str(Res.string.keys_import)) }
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
        title = { Text(if (error != null) str(Res.string.import_failed) else if (results == null) str(Res.string.import_running) else str(Res.string.import_done)) },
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
                                        "new" -> if (r.key.hasSecret) str(Res.string.import_new_secret) else str(Res.string.import_new_public)
                                        "updated" -> str(Res.string.import_updated)
                                        "secret_added" -> str(Res.string.import_secret_added)
                                        "revoked" -> str(Res.string.import_revoked)
                                        else -> str(Res.string.import_unchanged)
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
            if (results != null || error != null) TextButton(onClick = onDone) { Text(str(Res.string.action_ok)) }
        },
        dismissButton = { if (results == null && error == null) TextButton(onClick = onCancel) { Text(str(Res.string.action_cancel)) } },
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
                .onSuccess { app.toast(str(Res.string.msg_saved_as, ref.name)) }
                .onFailure { app.toast(errorText(it)) }
        }
    }

    ScreenScaffold(
        str(Res.string.detail_title),
        onBack = { nav.popBackStack() },
        actions = {
            IconButton(onClick = { menu = true }) { Icon(Icons.Outlined.MoreVert, str(Res.string.action_more)) }
            DropdownMenu(menu, onDismissRequest = { menu = false }) {
                DropdownMenuItem(text = { Text(str(Res.string.detail_update_from_network)) }, onClick = { menu = false; nav.navigate(LookupRoute(key.fingerprint)) })
                if (key.canCertify && !key.revoked) {
                    DropdownMenuItem(text = { Text(str(Res.string.detail_change_expiry)) }, onClick = { menu = false; changeExpiry = true })
                }
                if (key.hasSecret && key.version == 4) {
                    DropdownMenuItem(text = { Text(str(Res.string.card_move_title)) }, onClick = { menu = false; toCard = true })
                }
                if (key.hasSecret && key.subkeys.none { it.onCard }) {
                    DropdownMenuItem(text = { Text(if (key.isProtected) str(Res.string.detail_change_passphrase) else str(Res.string.detail_set_passphrase)) }, onClick = { menu = false; changePass = true })
                    DropdownMenuItem(text = { Text(str(Res.string.detail_delete_secret_only)) }, onClick = { menu = false; confirmDeleteSecret = true })
                }
                if (manage) {
                    DropdownMenuItem(text = { Text(str(Res.string.detail_make_revocation_cert)) }, onClick = { menu = false; revCert = true })
                    DropdownMenuItem(text = { Text(str(Res.string.detail_revoke_key), color = MaterialTheme.colorScheme.error) }, onClick = { menu = false; revokeKey = true })
                }
                DropdownMenuItem(text = { Text(str(Res.string.detail_delete_key), color = MaterialTheme.colorScheme.error) }, onClick = { menu = false; confirmDelete = true })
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
                        Text(str(Res.string.detail_fingerprint), style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Spacer(Modifier.height(4.dp))
                        Text(formatFingerprint(key.fingerprint), style = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace))
                    }
                    IconButton(onClick = { app.platform.copyToClipboard(str(Res.string.detail_fingerprint), key.fingerprint); app.toast(str(Res.string.msg_fingerprint_copied)) }) {
                        Icon(AppIcons.ContentCopy, str(Res.string.action_copy_fingerprint))
                    }
                }
            }

            Row(Modifier.fillMaxWidth().padding(top = 12.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(
                    onClick = { scope.launch { runCatching { app.client.exportKey(key.fingerprint, false) }.onSuccess { app.platform.shareText(it, str(Res.string.detail_public_key_of, key.displayName)) }.onFailure { app.toast(errorText(it)) } } },
                    modifier = Modifier.weight(1f),
                ) { Icon(Icons.Outlined.Share, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(str(Res.string.action_share_public_key)) }
                OutlinedButton(onClick = { exportTo(false) }, modifier = Modifier.weight(1f)) {
                    Icon(AppIcons.Save, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(str(Res.string.action_save_public_key))
                }
            }
            Row(Modifier.fillMaxWidth().padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                if (key.canEncrypt && key.usable) OutlinedButton(
                    onClick = { app.pendingRecipients = listOf(key.fingerprint); nav.navigate(EncryptRoute) },
                    modifier = Modifier.weight(1f),
                ) { Icon(Icons.Outlined.Lock, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(str(Res.string.action_encrypt_to_it)) }
                if (key.hasSecret) OutlinedButton(onClick = { confirmBackup = true }, modifier = Modifier.weight(1f)) {
                    Icon(AppIcons.Key, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(str(Res.string.action_backup_secret))
                }
            }

            SectionTitle(str(Res.string.detail_info))
            InfoRow(str(Res.string.field_algorithm), key.algorithm)
            InfoRow(str(Res.string.detail_key_id), key.keyId.chunked(4).joinToString(" "))
            InfoRow(str(Res.string.detail_created), app.platform.formatDate(key.created))
            InfoRow(str(Res.string.detail_expires), if (key.expires == 0L) str(Res.string.detail_never_expires) else app.platform.formatDate(key.expires))
            InfoRow(str(Res.string.detail_format), "OpenPGP v${key.version}")
            if (key.isOwn) InfoRow(
                str(Res.string.detail_protection),
                if (key.onCard) str(Res.string.detail_on_card) + (key.cardSerial?.let { str(Res.string.detail_card_serial, it) } ?: "")
                else if (key.isProtected) str(Res.string.detail_has_passphrase) else str(Res.string.detail_no_passphrase),
            )

            if (key.userIds.isNotEmpty()) {
                SectionTitle(str(Res.string.detail_user_ids))
                key.userIds.forEach { u ->
                    ListItem(
                        modifier = if (manage && !u.revoked) Modifier.clickable { uidMenu = u } else Modifier,
                        headlineContent = { Text(u.name.ifBlank { u.email.ifBlank { u.raw } }) },
                        supportingContent = if (u.name.isNotBlank() && (u.email.isNotBlank() || !u.comment.isNullOrBlank())) {
                            { Text(listOfNotNull(u.email.takeIf { it.isNotBlank() }, u.comment?.takeIf { it.isNotBlank() }).joinToString(" · ")) }
                        } else null,
                        trailingContent = {
                            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                                if (u.primary) SmallBadge(str(Res.string.badge_primary))
                                if (u.revoked) SmallBadge(str(Res.string.badge_revoked), MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
                            }
                        },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
            }
            if (manage) TextButton(onClick = { addUid = true }) {
                Icon(Icons.Outlined.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(str(Res.string.action_add_user_id))
            }

            SectionTitle(str(Res.string.detail_subkeys))
            key.subkeys.forEachIndexed { i, s ->
                if (i > 0) HorizontalDivider()
                SubkeyRow(s, primary = i == 0)
            }
        }
    }

    if (confirmDelete) ConfirmDialog(
        title = str(Res.string.delete_key_title),
        text = if (key.hasSecret) str(Res.string.delete_key_secret_text, key.displayName)
        else str(Res.string.delete_key_public_text, key.displayName),
        confirm = str(Res.string.action_delete), destructive = true,
        onDismiss = { confirmDelete = false },
        onConfirm = {
            confirmDelete = false
            scope.launch {
                runCatching { app.client.deleteKey(key.fingerprint, false) }
                    .onSuccess { app.toast(str(Res.string.msg_deleted)); app.refreshKeys() }
                    .onFailure { app.toast(errorText(it)) }
            }
        },
    )
    if (confirmDeleteSecret) ConfirmDialog(
        title = str(Res.string.delete_secret_title),
        text = str(Res.string.delete_secret_text),
        confirm = str(Res.string.action_delete_secret), destructive = true,
        onDismiss = { confirmDeleteSecret = false },
        onConfirm = {
            confirmDeleteSecret = false
            scope.launch {
                runCatching { app.client.deleteKey(key.fingerprint, true) }
                    .onSuccess { app.toast(str(Res.string.msg_secret_deleted)); app.refreshKeys() }
                    .onFailure { app.toast(errorText(it)) }
            }
        },
    )
    if (confirmBackup) ConfirmDialog(
        title = str(Res.string.action_backup_secret),
        text = if (key.isProtected) str(Res.string.backup_protected_text)
        else str(Res.string.backup_unprotected_text),
        confirm = str(Res.string.action_export),
        onDismiss = { confirmBackup = false },
        onConfirm = { confirmBackup = false; exportTo(true) },
    )
    if (changePass) ChangePassphraseDialog(key, onDismiss = { changePass = false })
    if (addUid) AddUserIdDialog(onDismiss = { addUid = false }) { name, email ->
        addUid = false
        certify(str(Res.string.action_add_user_id), str(Res.string.msg_user_id_added)) { u -> app.client.addUserId(key.fingerprint, u, name, email) }
    }
    uidMenu?.let { u ->
        AlertDialog(
            onDismissRequest = { uidMenu = null },
            title = { Text(u.raw) },
            text = { Text(str(Res.string.uid_changes_note)) },
            confirmButton = {
                if (!u.primary) TextButton(onClick = {
                    uidMenu = null
                    certify(str(Res.string.uid_set_primary_purpose), str(Res.string.msg_primary_set)) { x -> app.client.setPrimaryUserId(key.fingerprint, x, u.raw) }
                }) { Text(str(Res.string.action_set_primary)) }
            },
            dismissButton = {
                TextButton(onClick = { uidMenu = null; confirmRevokeUid = u }) { Text(str(Res.string.action_revoke_short), color = MaterialTheme.colorScheme.error) }
            },
        )
    }
    confirmRevokeUid?.let { u ->
        ConfirmDialog(
            title = str(Res.string.uid_revoke_title),
            text = str(Res.string.uid_revoke_text, u.raw),
            confirm = str(Res.string.action_revoke_short), destructive = true,
            onDismiss = { confirmRevokeUid = null },
            onConfirm = {
                confirmRevokeUid = null
                certify(str(Res.string.uid_revoke_purpose), str(Res.string.badge_revoked)) { x -> app.client.revokeUserId(key.fingerprint, x, u.raw) }
            },
        )
    }
    if (revCert) RevocationDialog(key, certificate = true, onDismiss = { revCert = false }) { reason, text ->
        revCert = false
        // Made first, then saved: no file is created when unlocking is cancelled.
        unlocker.start(key, key.certifyUnlockKind, str(Res.string.detail_make_revocation_cert)) { u ->
            val cert = app.client.revocationCert(key.fingerprint, u, reason, text)
            val ref = app.platform.createFile(key.fileBase() + "_REVOKE.asc") ?: return@start
            app.platform.writeText(ref, cert)
            app.toast(str(Res.string.msg_revocation_cert_saved, ref.name))
        }
    }
    if (revokeKey) RevocationDialog(key, certificate = false, onDismiss = { revokeKey = false }) { reason, text ->
        revokeKey = false
        certify(str(Res.string.detail_revoke_key), str(Res.string.msg_key_revoked)) { u -> app.client.revokeKey(key.fingerprint, u, reason, text) }
    }
    if (changeExpiry) ExpiryDialog(key, onDismiss = { changeExpiry = false }) { at ->
        changeExpiry = false
        unlocker.start(key, key.certifyUnlockKind, str(Res.string.detail_change_expiry)) { u ->
            app.client.setExpiry(key.fingerprint, u, at)
            app.refreshKeys()
            app.toast(if (at == 0L) str(Res.string.msg_never_expires) else str(Res.string.msg_expiry_changed, app.platform.formatDate(at)))
        }
    }
    UnlockHost(unlocker)
    if (toCard) MoveToCardDialog(key, onDismiss = { toCard = false }) {
        toCard = false
        app.refreshKeys()
        app.toast(str(Res.string.msg_written_to_card, it.card.serial))
    }
}

@Composable
private fun AddUserIdDialog(onDismiss: () -> Unit, onConfirm: (String, String) -> Unit) {
    var name by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    val emailBad = email.isNotBlank() && !Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(email.trim())
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(str(Res.string.action_add_user_id)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(str(Res.string.uid_add_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                OutlinedTextField(name, { name = it }, label = { Text(str(Res.string.field_name)) }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(
                    email, { email = it }, label = { Text(str(Res.string.field_email)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                    isError = emailBad, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email),
                )
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(name.trim(), email.trim()) }, enabled = (name.isNotBlank() || email.isNotBlank()) && !emailBad) { Text(str(Res.string.action_add)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
    )
}

private val revocationReasons get() = listOf(
    2 to str(Res.string.reason_compromised),
    1 to str(Res.string.reason_superseded),
    3 to str(Res.string.reason_retired),
    0 to str(Res.string.reason_none),
)

/** Asks for a revocation's reason; [certificate] makes one to keep instead of revoking now. */
@Composable
private fun RevocationDialog(key: KeyInfo, certificate: Boolean, onDismiss: () -> Unit, onConfirm: (Int, String) -> Unit) {
    var reason by remember { mutableStateOf(if (certificate) 2 else 3) }
    var ack by remember { mutableStateOf(certificate) }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(if (certificate) str(Res.string.detail_make_revocation_cert) else str(Res.string.revoke_key_title)) },
        text = {
            Column {
                Text(
                    if (certificate) str(Res.string.revocation_cert_text)
                    else str(Res.string.revoke_key_text),
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(8.dp))
                Text(str(Res.string.revoke_reason), style = MaterialTheme.typography.labelLarge)
                revocationReasons.forEach { (code, label) ->
                    Row(Modifier.fillMaxWidth().clickable { reason = code }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(reason == code, { reason = code })
                        Text(label)
                    }
                }
                if (!certificate) Row(Modifier.fillMaxWidth().clickable { ack = !ack }, verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(ack, { ack = it })
                    Text(str(Res.string.revoke_ack))
                }
            }
        },
        confirmButton = {
            TextButton(onClick = { onConfirm(reason, "") }, enabled = ack) {
                Text(if (certificate) str(Res.string.action_generate_and_save) else str(Res.string.action_revoke_short), color = if (certificate) Color.Unspecified else MaterialTheme.colorScheme.error)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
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
        title = { Text(str(Res.string.detail_change_expiry)) },
        text = {
            Column {
                Text(
                    str(Res.string.expiry_current) + (if (key.expires == 0L) str(Res.string.detail_never_expires) else app.platform.formatDate(key.expires)) +
                        if (key.expired) str(Res.string.expiry_expired_suffix) else "",
                    style = MaterialTheme.typography.bodyMedium,
                )
                Spacer(Modifier.height(8.dp))
                listOf(0, 1, 2, 5).forEach { y ->
                    Row(Modifier.fillMaxWidth().clickable { choice = y }, verticalAlignment = Alignment.CenterVertically) {
                        RadioButton(choice == y, { choice = y })
                        Text(if (y == 0) str(Res.string.detail_never_expires) else str(Res.string.expiry_years_from_now, expiryOptions.first { it.second == y * 365L * 86400 }.first, app.platform.formatDate(app.platform.plusYears(now, y))))
                    }
                }
                Spacer(Modifier.height(8.dp))
                Text(
                    str(Res.string.expiry_note),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        },
        confirmButton = { TextButton(onClick = { onConfirm(if (choice == 0) 0L else app.platform.plusYears(now, choice)) }) { Text(str(Res.string.action_change)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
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
                if (primary) SmallBadge(str(Res.string.subkey_primary))
                if (s.canCertify) SmallBadge(str(Res.string.badge_certify))
                if (s.canSign) SmallBadge(str(Res.string.action_sign))
                if (s.canEncrypt) SmallBadge(str(Res.string.action_encrypt))
                if (s.canAuth) SmallBadge(str(Res.string.subkey_auth))
            }
        }
        Text(s.keyId.chunked(4).joinToString(" "), style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace), color = MaterialTheme.colorScheme.onSurfaceVariant)
        val status = buildList {
            add(str(Res.string.subkey_created) + app.platform.formatDate(s.created))
            add(if (s.expires == 0L) str(Res.string.detail_never_expires) else str(Res.string.subkey_until) + app.platform.formatDate(s.expires))
            if (s.revoked) add(str(Res.string.badge_revoked)) else if (s.expired) add(str(Res.string.badge_expired))
            if (s.onCard) add(str(Res.string.subkey_secret_on_card))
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
        title = { Text(if (key.isProtected) str(Res.string.detail_change_passphrase) else str(Res.string.detail_set_passphrase)) },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                if (key.isProtected) PasswordField(old, { old = it; error = null }, str(Res.string.passphrase_current), isError = error != null, supporting = error)
                PasswordField(new, { new = it }, str(Res.string.passphrase_new), supporting = if (new.isEmpty()) str(Res.string.passphrase_empty_removes) else null)
                PasswordField(confirm, { confirm = it }, str(Res.string.passphrase_confirm_new), isError = mismatch, supporting = if (mismatch) str(Res.string.pin_mismatch) else null)
            }
        },
        confirmButton = {
            TextButton(
                enabled = !busy && confirm == new && (new.isNotEmpty() || key.isProtected),
                onClick = {
                    busy = true
                    scope.launch {
                        runCatching { app.client.changePassphrase(key.fingerprint, old, new) }
                            .onSuccess { app.toast(str(Res.string.msg_passphrase_updated)); app.refreshKeys(); onDismiss() }
                            .onFailure { error = errorText(it) }
                        busy = false
                    }
                },
            ) { Text(str(Res.string.action_save)) }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
    )
}

// ---- Create key ----

private data class AlgoOption(val id: String, val title: String, val desc: String)

private val algoOptions get() = listOf(
    AlgoOption("curve25519", str(Res.string.card_algo_25519), str(Res.string.algo_25519_desc)),
    AlgoOption("rsa4096", "RSA 4096", str(Res.string.algo_rsa4096_desc)),
    AlgoOption("rsa3072", "RSA 3072", str(Res.string.algo_rsa3072_desc)),
    AlgoOption("v6-ed25519", str(Res.string.algo_v6_title), str(Res.string.algo_v6_desc)),
)

private val expiryOptions get() = listOf(str(Res.string.expiry_never) to 0L, str(Res.string.expiry_1y) to 365L * 86400, str(Res.string.expiry_2y) to 2 * 365L * 86400, str(Res.string.expiry_5y) to 5 * 365L * 86400)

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
                    app.toast(str(Res.string.msg_key_created))
                    nav.navigate(KeyDetailRoute(k.fingerprint)) { popUpTo<CreateKeyRoute> { inclusive = true } }
                }
                .onFailure { app.toast(errorText(it)) }
            busy = false
        }
    }

    ScreenScaffold(str(Res.string.action_create_key), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            Text(
                str(Res.string.create_intro),
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            OutlinedTextField(
                name, { name = it }, label = { Text(str(Res.string.field_name)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next),
            )
            Spacer(Modifier.height(8.dp))
            OutlinedTextField(
                email, { email = it }, label = { Text(str(Res.string.field_email)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
                isError = emailBad, supportingText = if (emailBad) { { Text(str(Res.string.create_email_invalid)) } } else null,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Next),
            )
            SectionTitle(str(Res.string.field_passphrase))
            Text(
                str(Res.string.create_passphrase_note),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            PasswordField(pass, { pass = it }, str(Res.string.field_passphrase), supporting = passwordHint(pass))
            Spacer(Modifier.height(8.dp))
            PasswordField(pass2, { pass2 = it }, str(Res.string.field_confirm_passphrase), isError = mismatch, supporting = if (mismatch) str(Res.string.pin_mismatch) else null)

            ListItem(
                modifier = Modifier.padding(top = 12.dp).clickable { advanced = !advanced },
                headlineContent = { Text(str(Res.string.create_advanced)) },
                supportingContent = { Text(str(Res.string.create_advanced_summary, algoOptions.first { it.id == algo }.title.substringBefore('（').substringBefore(" ("), expiryOptions.first { it.second == expiry }.first)) },
                trailingContent = { Icon(if (advanced) AppIcons.ExpandLess else AppIcons.ExpandMore, null) },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
            )
            if (advanced) {
                Text(str(Res.string.field_algorithm), style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(start = 16.dp, top = 4.dp))
                algoOptions.forEach { o ->
                    ListItem(
                        modifier = Modifier.clickable { algo = o.id },
                        leadingContent = { RadioButton(algo == o.id, { algo = o.id }) },
                        headlineContent = { Text(o.title) },
                        supportingContent = { Text(o.desc) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
                Text(str(Res.string.field_expiry), style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(start = 16.dp, top = 8.dp, bottom = 8.dp))
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    expiryOptions.forEachIndexed { i, (label, secs) ->
                        SegmentedButton(expiry == secs, { expiry = secs }, SegmentedButtonDefaults.itemShape(i, expiryOptions.size)) { Text(label) }
                    }
                }
            }

            BusyButton(str(Res.string.action_create_key), busy, valid) { if (pass.isEmpty()) noPassConfirm = true else generate() }
            if (busy && algo.startsWith("rsa")) {
                Text(str(Res.string.create_rsa_slow), Modifier.fillMaxWidth().padding(top = 8.dp), textAlign = TextAlign.Center, style = MaterialTheme.typography.bodySmall)
            }
        }
    }

    if (noPassConfirm) ConfirmDialog(
        title = str(Res.string.create_no_pass_title),
        text = str(Res.string.create_no_pass_text),
        confirm = str(Res.string.create_anyway),
        onDismiss = { noPassConfirm = false; noPassAck = false },
        onConfirm = { if (noPassAck) { noPassConfirm = false; generate() } },
        extra = {
            Row(Modifier.padding(top = 12.dp).clickable { noPassAck = !noPassAck }, verticalAlignment = Alignment.CenterVertically) {
                Checkbox(noPassAck, { noPassAck = it })
                Text(str(Res.string.create_ack_risk))
            }
        },
    )
}

private fun passwordHint(p: String): String? = when {
    p.isEmpty() -> null
    p.length < 8 -> str(Res.string.strength_short)
    p.length < 12 -> str(Res.string.strength_ok)
    else -> str(Res.string.strength_good)
}

