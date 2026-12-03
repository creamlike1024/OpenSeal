@file:OptIn(ExperimentalMaterial3Api::class)

package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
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
import org.openseal.app.core.SealException
import kotlinx.coroutines.CancellationException
import org.openseal.app.LocalApp
import org.openseal.app.core.FileRef
import org.openseal.app.core.Input
import org.openseal.app.core.Inspection
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SigResult
import org.openseal.app.core.Unlock
import org.openseal.app.errorText

private val pgpExtensions = listOf(".gpg", ".pgp", ".asc", ".sig")

private fun stripPgpExt(name: String): String? =
    pgpExtensions.firstOrNull { name.endsWith(it, ignoreCase = true) && name.length > it.length }?.let { name.dropLast(it.length) }

/** The user's default key for an operation: the first usable own key. */
private fun defaultOwnKey(keys: List<KeyInfo>, encrypt: Boolean): KeyInfo? =
    keys.firstOrNull { it.isOwn && it.usable && (if (encrypt) it.canEncrypt else it.canSign) }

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
        Text(str(Res.string.op_no_secret), color = MaterialTheme.colorScheme.error, modifier = Modifier.padding(vertical = 8.dp))
        return
    }
    Card(onClick = { if (keys.size > 1) picking = true }, modifier = Modifier.fillMaxWidth()) {
        KeyRow(selected, onClick = null, trailing = { if (keys.size > 1) TextButton(onClick = { picking = true }) { Text(str(Res.string.action_change_file)) } })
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
    val signers = keys.filter { it.isOwn && it.usable && it.canSign }
    var signerFpr by remember { mutableStateOf<String?>(null) }
    val signer = signers.firstOrNull { it.fingerprint == signerFpr } ?: signers.firstOrNull()
    var sign by remember { mutableStateOf(true) }
    var armor by remember { mutableStateOf(false) }
    var picking by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<FileRef?>(null) }
    var outText by remember { mutableStateOf<String?>(null) }
    LaunchedEffect(recipients.toList(), toSelf, usePassword, password, sign, signer?.fingerprint, armor) { saved = null; outText = null }

    val finalRecipients = (recipients + listOfNotNull(self?.fingerprint?.takeIf { toSelf })).distinct()
    val passwordOk = !usePassword || (password.isNotEmpty() && password == password2)
    val canRun = input.current != null && (finalRecipients.isNotEmpty() || (usePassword && password.isNotEmpty())) && passwordOk &&
        (!sign || signer != null)

    val unlocker = rememberUnlocker()

    suspend fun op(signerUnlock: Unlock) {
        val src = input.current ?: return
        busy = true
        try {
            val textOut = input.textMode
            val dest = if (textOut) null else {
                val f = (src as Input.File).ref
                app.platform.createFile(f.name + if (armor) ".asc" else ".gpg") ?: return
            }
            val t = app.client.encrypt(
                src, dest, finalRecipients, password.takeIf { usePassword },
                signer?.fingerprint?.takeIf { sign }, signerUnlock, armor = armor || textOut,
            )
            saved = dest; outText = t
        } finally {
            busy = false
        }
    }

    ScreenScaffold(str(Res.string.action_encrypt), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle(str(Res.string.encrypt_content))
            InputPicker(input, str(Res.string.encrypt_text_label), onChanged = { saved = null; outText = null })

            SectionTitle(str(Res.string.encrypt_recipients))
            Text(str(Res.string.encrypt_recipients_note), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
            if (self != null) SettingSwitch(str(Res.string.encrypt_to_self), str(Res.string.encrypt_to_self_hint, self.displayName), toSelf) { toSelf = it }
            recipients.mapNotNull { app.key(it) }.forEach { k ->
                KeyRow(k, onClick = null, trailing = {
                    IconButton(onClick = { recipients.remove(k.fingerprint) }) { Icon(Icons.Outlined.Close, str(Res.string.action_remove)) }
                })
            }
            OutlinedButton(onClick = { picking = true }, modifier = Modifier.padding(top = 4.dp)) {
                Icon(Icons.Outlined.Add, null, Modifier.size(18.dp)); Spacer(Modifier.width(6.dp)); Text(str(Res.string.encrypt_add_recipient))
            }

            SectionTitle(str(Res.string.encrypt_options))
            SettingSwitch(str(Res.string.encrypt_with_password), str(Res.string.encrypt_with_password_hint), usePassword) { usePassword = it }
            if (usePassword) {
                PasswordField(password, { password = it }, str(Res.string.field_passphrase))
                Spacer(Modifier.height(8.dp))
                val mismatch = password2.isNotEmpty() && password != password2
                PasswordField(password2, { password2 = it }, str(Res.string.field_confirm_passphrase), isError = mismatch, supporting = if (mismatch) str(Res.string.pin_mismatch) else null)
            }
            SettingSwitch(str(Res.string.action_sign), str(Res.string.encrypt_sign_hint), sign && signer != null, enabled = signer != null) { sign = it }
            if (sign && signer != null) OwnKeySelector(str(Res.string.op_signing_key), signers, signer) { signerFpr = it.fingerprint }
            if (!input.textMode) SettingSwitch(str(Res.string.op_armor), str(Res.string.op_armor_hint), armor) { armor = it }

            BusyButton(str(Res.string.action_encrypt), busy, canRun) {
                if (sign && signer != null) unlocker.start(signer, sign = true, purpose = str(Res.string.action_sign)) { op(it) }
                else unlocker.plain { op(Unlock.None) }
            }
            saved?.let { SavedFileCard(it, str(Res.string.encrypt_saved)) }
            outText?.let { OutputTextCard(str(Res.string.encrypt_result), it) }
        }
    }

    if (picking) KeyPickerSheet(
        str(Res.string.encrypt_pick_recipients),
        keys.filter { it.canEncrypt && it.usable && it.fingerprint != self?.fingerprint },
        recipients.toSet(), multi = true,
        onDismiss = { picking = false },
    ) { s -> picking = false; recipients.clear(); recipients.addAll(s) }
    UnlockHost(unlocker)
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
    var askPassword by remember { mutableStateOf(false) }
    var passwordError by remember { mutableStateOf<String?>(null) }
    var checking by remember { mutableStateOf(false) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<FileRef?>(null) }
    var outText by remember { mutableStateOf<String?>(null) }
    var sig by remember { mutableStateOf<SigResult?>(null) }

    // Own keys first with a local secret, then cards.
    val mine = ins?.recipients.orEmpty().filter { it.hasSecret || it.onCard }
        .sortedBy { it.onCard }.mapNotNull { app.key(it.fingerprint) }
    val unlocker = rememberUnlocker()

    suspend fun op(key: KeyInfo?, unlock: Unlock, password: String?) {
        val src = input.current ?: return
        busy = true
        try {
            val dest = if (src is Input.File) {
                app.platform.createFile(stripPgpExt(src.ref.name) ?: (src.ref.name + ".decrypted")) ?: return
            } else null
            val r = app.client.decrypt(src, dest, key?.fingerprint, unlock, password)
            saved = dest; outText = r.text; sig = r.result?.signature
        } finally {
            busy = false
        }
    }

    fun start() {
        val i = ins ?: return
        val k = mine.firstOrNull()
        when {
            k != null -> unlocker.start(k, sign = false, purpose = str(Res.string.action_decrypt)) { op(k, it, null) }
            i.symmetric -> askPassword = true
            i.recipients.any { it.hidden } -> unlocker.plain { op(null, Unlock.None, null) }
            else -> app.toast(str(Res.string.decrypt_not_for_you))
        }
    }

    ScreenScaffold(str(Res.string.action_decrypt), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle(str(Res.string.decrypt_content))
            InputPicker(input, str(Res.string.decrypt_paste), "-----BEGIN PGP MESSAGE-----", onChanged = { saved = null; outText = null; sig = null })

            when (ins?.kind) {
                null, "encrypted" -> {}
                "signed", "cleartext", "signature" -> InfoCard(str(Res.string.decrypt_is_signed), str(Res.string.action_go_verify)) {
                    app.pendingInput = input.current; nav.navigate(VerifyRoute) { popUpTo<DecryptRoute> { inclusive = true } }
                }
                "public_key", "secret_key" -> InfoCard(str(Res.string.decrypt_is_key), str(Res.string.action_go_import)) { nav.goTab(KeysRoute) }
                else -> InfoCard(str(Res.string.decrypt_not_encrypted))
            }

            if (ins?.kind == "encrypted") {
                SectionTitle(str(Res.string.decrypt_recipients))
                ins.recipients.forEach { r ->
                    val k = app.key(r.fingerprint)
                    if (k != null) KeyRow(k, onClick = null, trailing = {
                        if (r.onCard) SmallBadge(str(Res.string.tab_card)) else if (r.hasSecret) SmallBadge(str(Res.string.decrypt_your_key))
                    })
                    else ListItem(
                        leadingContent = { Icon(Icons.Outlined.Lock, null) },
                        headlineContent = { Text(if (r.hidden) str(Res.string.decrypt_hidden_recipient) else str(Res.string.decrypt_unknown_key)) },
                        supportingContent = { if (!r.hidden) Text(str(Res.string.decrypt_key_id, r.keyId.chunked(4).joinToString(" "))) },
                        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    )
                }
                if (ins.symmetric) ListItem(
                    leadingContent = { Icon(AppIcons.Key, null) },
                    headlineContent = { Text(str(Res.string.field_passphrase)) },
                    supportingContent = { Text(str(Res.string.decrypt_password_ok)) },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
                if (mine.isEmpty() && !ins.symmetric && ins.recipients.none { it.hidden }) {
                    InfoCard(str(Res.string.decrypt_no_key))
                }
            }

            BusyButton(str(Res.string.action_decrypt), busy, ins?.kind == "encrypted") { start() }
            sig?.let { SignatureCard(it) }
            saved?.let { SavedFileCard(it, str(Res.string.decrypt_saved)) }
            outText?.let { OutputTextCard(str(Res.string.decrypt_result), it, sensitive = true) }
        }
    }

    UnlockHost(unlocker)
    if (askPassword) TextPromptDialog(
        str(Res.string.passphrase_title), str(Res.string.decrypt_password_hint), str(Res.string.action_decrypt), password = true,
        onDismiss = { askPassword = false; passwordError = null }, error = passwordError, busy = checking,
    ) { pw ->
        val src = input.current ?: return@TextPromptDialog
        checking = true
        passwordError = null
        scope.launch {
            // The password is tried before asking where to save: a wrong one keeps the dialog open.
            val check = try {
                app.client.decrypt(src, null, null, Unlock.None, pw, discard = src is Input.File)
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (e is SealException && e.code == "no_decrypt_key") passwordError = str(Res.string.error_bad_passphrase)
                else { askPassword = false; app.toast(errorText(e)) }
                null
            } finally {
                checking = false
            }
            if (check == null) return@launch
            askPassword = false
            passwordError = null
            if (src is Input.File) unlocker.plain { op(null, Unlock.None, pw) }
            else { saved = null; outText = check.text; sig = check.result?.signature }
        }
    }
}

// ---- Sign ----

@Composable
fun SignScreen(nav: NavController) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val keys by app.keys.collectAsState()
    val input = rememberInputState(remember { app.takePending() })
    val signers = keys.filter { it.isOwn && it.usable && it.canSign }
    var signerFpr by remember { mutableStateOf<String?>(null) }
    val signer = signers.firstOrNull { it.fingerprint == signerFpr } ?: signers.firstOrNull()
    var detached by remember { mutableStateOf(true) }
    var armor by remember { mutableStateOf(true) }
    var busy by remember { mutableStateOf(false) }
    var saved by remember { mutableStateOf<FileRef?>(null) }
    var outText by remember { mutableStateOf<String?>(null) }
    // A result made with other options no longer matches what the screen shows.
    LaunchedEffect(signer?.fingerprint, detached, armor) { saved = null; outText = null }

    val unlocker = rememberUnlocker()

    suspend fun op(unlock: Unlock) {
        val src = input.current ?: return
        val s = signer ?: return
        busy = true
        try {
            if (src is Input.File) {
                val ext = if (detached) (if (armor) ".asc" else ".sig") else (if (armor) ".asc" else ".gpg")
                val dest = app.platform.createFile(src.ref.name + ext) ?: return
                app.client.sign(src, dest, s.fingerprint, unlock, if (detached) "detached" else "inline", armor)
                saved = dest
            } else {
                outText = app.client.sign(src, null, s.fingerprint, unlock, "cleartext", true)
            }
        } finally {
            busy = false
        }
    }

    ScreenScaffold(str(Res.string.action_sign), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle(str(Res.string.sign_content))
            InputPicker(input, str(Res.string.sign_text_label), onChanged = { saved = null; outText = null })

            SectionTitle(str(Res.string.op_signing_key))
            OwnKeySelector(str(Res.string.op_signing_key), signers, signer) { signerFpr = it.fingerprint }
            if (signer == null) TextButton(onClick = { nav.navigate(CreateKeyRoute) }) { Text(str(Res.string.action_create_key)) }

            if (!input.textMode) {
                SectionTitle(str(Res.string.sign_mode))
                SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
                    SegmentedButton(detached, { detached = true }, SegmentedButtonDefaults.itemShape(0, 2)) { Text(str(Res.string.sign_detached)) }
                    SegmentedButton(!detached, { detached = false }, SegmentedButtonDefaults.itemShape(1, 2)) { Text(str(Res.string.sign_inline)) }
                }
                Text(
                    if (detached) str(Res.string.sign_detached_hint)
                    else str(Res.string.sign_inline_hint),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(top = 8.dp),
                )
                SettingSwitch(str(Res.string.op_armor), null, armor) { armor = it }
            } else {
                InfoCard(str(Res.string.sign_cleartext_hint))
            }

            BusyButton(str(Res.string.action_sign), busy, input.current != null && signer != null) {
                signer?.let { k -> unlocker.start(k, sign = true, purpose = str(Res.string.action_sign)) { op(it) } }
            }
            saved?.let { SavedFileCard(it, str(Res.string.sign_saved)) }
            outText?.let { OutputTextCard(str(Res.string.sign_result), it) }
        }
    }
    UnlockHost(unlocker)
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

    ScreenScaffold(str(Res.string.verify_title), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            SectionTitle(str(Res.string.action_sign))
            InputPicker(input, str(Res.string.verify_paste), "-----BEGIN PGP SIGNED MESSAGE-----", onChanged = ::reset)

            when (ins?.kind) {
                null, "signature", "signed", "cleartext" -> {}
                "encrypted" -> InfoCard(str(Res.string.verify_is_encrypted), str(Res.string.action_go_decrypt)) {
                    app.pendingInput = input.current; nav.navigate(DecryptRoute) { popUpTo<VerifyRoute> { inclusive = true } }
                }
                else -> InfoCard(str(Res.string.verify_not_signed))
            }

            if (detached) {
                SectionTitle(str(Res.string.verify_data_title))
                Text(str(Res.string.verify_data_hint), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Spacer(Modifier.height(8.dp))
                InputPicker(data, str(Res.string.verify_data_text), onChanged = ::reset)
            }

            BusyButton(str(Res.string.action_verify), busy, (detached && data.current != null) || inline) { verify() }
            result?.let { SignatureCard(it) }
            content?.let { OutputTextCard(str(Res.string.verify_content), it) }
            // Content whose signature is bad is not offered as a file: it may be forged.
            if (result != null && result?.status != "bad" && inline && input.current is Input.File && saved == null) {
                FilledTonalButton(onClick = ::saveContent, modifier = Modifier.padding(top = 12.dp)) { Text(str(Res.string.verify_extract_save)) }
            }
            saved?.let { SavedFileCard(it) }
        }
    }
}
