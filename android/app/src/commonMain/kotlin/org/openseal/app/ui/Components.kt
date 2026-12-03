@file:OptIn(ExperimentalMaterial3Api::class)

package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.ExperimentalFoundationApi
import androidx.compose.foundation.relocation.BringIntoViewRequester
import androidx.compose.foundation.relocation.bringIntoViewRequester
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Check
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.rememberModalBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.FileRef
import org.openseal.app.core.Input
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SigResult
import org.openseal.app.errorText

fun formatFingerprint(fpr: String): String =
    fpr.chunked(4).chunked(5).joinToString("\n") { it.joinToString(" ") }

private val avatarColors = listOf(
    Color(0xFF00897B), Color(0xFF5E35B1), Color(0xFFD81B60), Color(0xFF3949AB),
    Color(0xFFF4511E), Color(0xFF43A047), Color(0xFF8E24AA), Color(0xFF00ACC1),
)

@Composable
fun KeyAvatar(key: KeyInfo, size: Int = 40) {
    val c = avatarColors[(key.fingerprint.hashCode() and 0x7fffffff) % avatarColors.size]
    Box(
        Modifier.size(size.dp).background(c, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            key.displayName.firstOrNull { it.isLetterOrDigit() }?.uppercase() ?: "?",
            color = Color.White,
            style = if (size >= 56) MaterialTheme.typography.headlineSmall else MaterialTheme.typography.titleMedium,
        )
    }
}

@Composable
fun SmallBadge(text: String, color: Color = MaterialTheme.colorScheme.secondaryContainer, onColor: Color = MaterialTheme.colorScheme.onSecondaryContainer) {
    Surface(color = color, shape = RoundedCornerShape(6.dp)) {
        Text(text, Modifier.padding(horizontal = 6.dp, vertical = 2.dp), style = MaterialTheme.typography.labelSmall, color = onColor)
    }
}

@Composable
fun KeyStatusBadges(key: KeyInfo) {
    FlowRow(horizontalArrangement = Arrangement.spacedBy(4.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        if (key.revoked) SmallBadge(str(Res.string.badge_revoked), MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
        else if (key.expired) SmallBadge(str(Res.string.badge_expired), MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
        if (key.hasSecret) SmallBadge(str(Res.string.badge_secret), MaterialTheme.colorScheme.primaryContainer, MaterialTheme.colorScheme.onPrimaryContainer)
        if (key.subkeys.any { it.onCard }) SmallBadge(str(Res.string.tab_card))
        if (key.version == 6) SmallBadge("v6")
    }
}

@Composable
fun KeyRow(key: KeyInfo, onClick: (() -> Unit)?, trailing: @Composable (() -> Unit)? = null) {
    ListItem(
        modifier = if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier,
        leadingContent = { KeyAvatar(key) },
        headlineContent = { Text(key.displayName, maxLines = 1, overflow = TextOverflow.Ellipsis) },
        supportingContent = {
            Column {
                val sub = listOf(key.email, key.shortId.chunked(4).joinToString(" ")).filter { it.isNotBlank() }.joinToString(" · ")
                Text(sub, maxLines = 1, overflow = TextOverflow.Ellipsis)
                if (key.revoked || key.expired || key.hasSecret || key.onCard || key.version == 6) {
                    Spacer(Modifier.padding(top = 4.dp))
                    KeyStatusBadges(key)
                }
            }
        },
        trailingContent = trailing,
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        modifier.padding(top = 20.dp, bottom = 8.dp),
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.primary,
    )
}

@Composable
fun SettingSwitch(title: String, subtitle: String?, checked: Boolean, enabled: Boolean = true, onChange: (Boolean) -> Unit) {
    ListItem(
        modifier = Modifier.clickable(enabled = enabled) { onChange(!checked) },
        headlineContent = { Text(title) },
        supportingContent = subtitle?.let { { Text(it) } },
        trailingContent = { Switch(checked, onChange, enabled = enabled) },
        colors = ListItemDefaults.colors(containerColor = Color.Transparent),
    )
}

// ---- Input (file or text) ----

class InputState(initial: Input?, defaultText: Boolean = false) {
    var textMode by mutableStateOf(if (initial != null) initial is Input.Text else defaultText)
    var file by mutableStateOf((initial as? Input.File)?.ref)
    var text by mutableStateOf((initial as? Input.Text)?.text ?: "")

    val current: Input?
        get() = if (textMode) text.takeIf { it.isNotEmpty() }?.let { Input.Text(it) }
        else file?.let { Input.File(it) }
}

@Composable
fun rememberInputState(initial: Input?, defaultText: Boolean = false) = remember { InputState(initial, defaultText) }

@Composable
fun InputPicker(
    state: InputState,
    textLabel: String,
    textPlaceholder: String = "",
    onChanged: () -> Unit = {},
) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        SingleChoiceSegmentedButtonRow(Modifier.fillMaxWidth()) {
            SegmentedButton(
                selected = !state.textMode, onClick = { state.textMode = false; onChanged() },
                shape = SegmentedButtonDefaults.itemShape(0, 2),
            ) { Text(str(Res.string.input_file)) }
            SegmentedButton(
                selected = state.textMode, onClick = { state.textMode = true; onChanged() },
                shape = SegmentedButtonDefaults.itemShape(1, 2),
            ) { Text(str(Res.string.input_text)) }
        }
        if (state.textMode) {
            OutlinedTextField(
                value = state.text,
                onValueChange = { state.text = it; onChanged() },
                modifier = Modifier.fillMaxWidth().heightIn(min = 140.dp, max = 320.dp),
                label = { Text(textLabel) },
                placeholder = { Text(textPlaceholder) },
                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                trailingIcon = {
                    IconButton(onClick = {
                        app.platform.readClipboard()?.let { state.text = it; onChanged() } ?: app.toast(str(Res.string.msg_clipboard_empty))
                    }) { Icon(AppIcons.ContentPaste, str(Res.string.action_paste)) }
                },
            )
        } else {
            FileCard(state.file, onPick = {
                scope.launch { app.platform.pickFile()?.let { state.file = it; onChanged() } }
            })
        }
    }
}

@Composable
fun FileCard(file: FileRef?, emptyText: String = str(Res.string.input_choose_file), onPick: () -> Unit) {
    val app = LocalApp.current
    OutlinedCard(onClick = onPick, modifier = Modifier.fillMaxWidth()) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(AppIcons.Description, null, tint = MaterialTheme.colorScheme.primary)
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f)) {
                if (file == null) {
                    Text(emptyText, style = MaterialTheme.typography.titleMedium)
                    Text(str(Res.string.input_tap_to_browse), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    Text(file.name, style = MaterialTheme.typography.titleMedium, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    file.size?.let {
                        Text(app.platform.formatSize(it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                }
            }
            if (file != null) TextButton(onClick = onPick) { Text(str(Res.string.action_change_file)) }
        }
    }
}

// ---- Buttons and results ----

@Composable
fun BusyButton(text: String, busy: Boolean, enabled: Boolean, onClick: () -> Unit) {
    Button(
        onClick = onClick,
        enabled = enabled && !busy,
        modifier = Modifier.fillMaxWidth().padding(top = 24.dp).heightIn(min = 52.dp),
    ) {
        if (busy) {
            CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
            Spacer(Modifier.width(12.dp))
            Text(str(Res.string.msg_working))
        } else Text(text)
    }
}

/** Scrolls the screen to show this, when it first appears or [key] changes: results come below the form. */
@OptIn(ExperimentalFoundationApi::class)
@Composable
fun Modifier.revealWhenShown(key: Any?): Modifier {
    val requester = remember { BringIntoViewRequester() }
    LaunchedEffect(key) { requester.bringIntoView() }
    return bringIntoViewRequester(requester)
}

@Composable
fun OutputTextCard(title: String, text: String, sensitive: Boolean = false) {
    val app = LocalApp.current
    Card(Modifier.fillMaxWidth().padding(top = 16.dp).revealWhenShown(text)) {
        Column(Modifier.padding(16.dp)) {
            Text(title, style = MaterialTheme.typography.titleSmall)
            Spacer(Modifier.padding(top = 8.dp))
            Surface(color = MaterialTheme.colorScheme.surface, shape = RoundedCornerShape(8.dp), modifier = Modifier.fillMaxWidth()) {
                Text(
                    text,
                    Modifier.padding(12.dp).heightIn(max = 360.dp),
                    style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace),
                    maxLines = 40, overflow = TextOverflow.Ellipsis,
                )
            }
            Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilledTonalButton(onClick = { app.platform.copyToClipboard(title, text, sensitive); app.toast(str(Res.string.msg_copied)) }) {
                    Icon(AppIcons.ContentCopy, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text(str(Res.string.action_copy))
                }
                if (!sensitive) {
                    TextButton(onClick = { app.platform.shareText(text, title) }) {
                        Icon(Icons.Outlined.Share, null, Modifier.size(18.dp)); Spacer(Modifier.width(8.dp)); Text(str(Res.string.action_share))
                    }
                }
            }
        }
    }
}

@Composable
fun SavedFileCard(ref: FileRef, message: String = str(Res.string.msg_saved)) {
    val app = LocalApp.current
    Card(
        Modifier.fillMaxWidth().padding(top = 16.dp).revealWhenShown(ref),
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
    ) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(AppIcons.TaskAlt, null, tint = MaterialTheme.colorScheme.onPrimaryContainer)
            Spacer(Modifier.width(16.dp))
            Column(Modifier.weight(1f)) {
                Text(message, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
                Text(ref.name, style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onPrimaryContainer)
            }
            IconButton(onClick = { app.platform.shareFile(ref) }) {
                Icon(Icons.Outlined.Share, str(Res.string.action_share), tint = MaterialTheme.colorScheme.onPrimaryContainer)
            }
        }
    }
}

@Composable
fun SignatureCard(sig: SigResult) {
    val app = LocalApp.current
    val (icon: ImageVector, title: String, bg: Color, fg: Color) = when (sig.status) {
        "valid" -> Quad(AppIcons.TaskAlt, str(Res.string.sig_valid), StatusColors.goodContainer(), StatusColors.good())
        "unknown_key" -> Quad(AppIcons.HelpOutline, str(Res.string.sig_unknown_key), StatusColors.warnContainer(), StatusColors.warn())
        "not_signed" -> Quad(AppIcons.Remove, str(Res.string.sig_not_signed), MaterialTheme.colorScheme.surfaceVariant, MaterialTheme.colorScheme.onSurfaceVariant)
        else -> Quad(AppIcons.ErrorOutline, badSignatureTitle(sig.message), MaterialTheme.colorScheme.errorContainer, MaterialTheme.colorScheme.onErrorContainer)
    }
    var details by remember(sig) { mutableStateOf(false) }
    Card(Modifier.fillMaxWidth().padding(top = 16.dp).revealWhenShown(sig), colors = CardDefaults.cardColors(containerColor = bg)) {
        Row(Modifier.padding(16.dp)) {
            Icon(icon, null, tint = fg)
            Spacer(Modifier.width(16.dp))
            Column {
                Text(title, style = MaterialTheme.typography.titleMedium, color = fg, fontWeight = FontWeight.SemiBold)
                when (sig.status) {
                    "valid", "bad" -> sig.userId?.let { Text(str(Res.string.sig_signer, it), style = MaterialTheme.typography.bodyMedium) }
                    "unknown_key" -> Text(str(Res.string.sig_import_to_verify, sig.signerKeyId ?: "?"), style = MaterialTheme.typography.bodyMedium)
                }
                if (sig.status != "not_signed") {
                    sig.fingerprint?.let {
                        Text(formatFingerprint(it), style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                    } ?: sig.signerKeyId?.let { Text(str(Res.string.sig_key_id, it), style = MaterialTheme.typography.bodySmall) }
                    if (sig.created > 0) Text(str(Res.string.sig_time, app.platform.formatDateTime(sig.created)), style = MaterialTheme.typography.bodySmall)
                }
                if (sig.status == "bad" && sig.message != null) {
                    // The core's own words (English), only for whoever wants them.
                    TextButton(onClick = { details = !details }, contentPadding = PaddingValues(0.dp)) {
                        Text(str(Res.string.sig_details), color = fg)
                        Icon(if (details) AppIcons.ExpandLess else AppIcons.ExpandMore, null, tint = fg)
                    }
                    if (details) Text(sig.message, style = MaterialTheme.typography.bodySmall)
                }
            }
        }
    }
}

/** Why a signature is bad, from the core's message: a key problem is not tampering. */
private fun badSignatureTitle(message: String?): String {
    val m = message.orEmpty()
    return when {
        "revoked" in m -> str(Res.string.sig_bad_revoked)
        "key expired" in m -> str(Res.string.sig_bad_key_expired)
        "signature expired" in m -> str(Res.string.sig_bad_expired)
        "older than the key" in m -> str(Res.string.sig_bad_before_key)
        "weak algorithms" in m -> str(Res.string.sig_bad_weak)
        else -> str(Res.string.sig_bad)
    }
}

private data class Quad(val a: ImageVector, val b: String, val c: Color, val d: Color)

// ---- Dialogs ----

@Composable
fun PasswordField(
    value: String, onChange: (String) -> Unit, label: String,
    modifier: Modifier = Modifier, isError: Boolean = false, supporting: String? = null,
) {
    var visible by remember { mutableStateOf(false) }
    OutlinedTextField(
        value = value, onValueChange = onChange, label = { Text(label) },
        modifier = modifier.fillMaxWidth(), singleLine = true, isError = isError,
        supportingText = supporting?.let { { Text(it) } },
        visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
        trailingIcon = {
            IconButton(onClick = { visible = !visible }) {
                Icon(if (visible) AppIcons.VisibilityOff else AppIcons.Visibility, if (visible) str(Res.string.action_hide) else str(Res.string.action_show))
            }
        },
    )
}

/** Asks for a key's passphrase and checks it before handing it over. */
@Composable
fun PassphraseDialog(key: KeyInfo, purpose: String, onDismiss: () -> Unit, onUnlocked: (String) -> Unit) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    var pass by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    fun submit() {
        busy = true
        scope.launch {
            runCatching { app.client.checkPassphrase(key.fingerprint, pass) }
                .onSuccess { onUnlocked(pass) }
                .onFailure { error = errorText(it) }
            busy = false
        }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(AppIcons.Key, null) },
        title = { Text(str(Res.string.passphrase_title)) },
        text = {
            Column {
                Text(str(Res.string.passphrase_purpose, purpose), style = MaterialTheme.typography.bodyMedium)
                Text(key.displayName + (key.email.takeIf { it.isNotBlank() }?.let { " <$it>" } ?: ""), style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
                Spacer(Modifier.padding(top = 12.dp))
                PasswordField(pass, { pass = it; error = null }, str(Res.string.field_passphrase), isError = error != null, supporting = error)
            }
        },
        confirmButton = { TextButton(onClick = ::submit, enabled = !busy && pass.isNotEmpty()) { Text(if (busy) str(Res.string.passphrase_checking) else str(Res.string.action_unlock)) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
    )
}

@Composable
fun TextPromptDialog(
    title: String, label: String, confirm: String, password: Boolean, onDismiss: () -> Unit,
    error: String? = null, busy: Boolean = false, onConfirm: (String) -> Unit,
) {
    var v by remember { mutableStateOf("") }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            if (password) PasswordField(v, { v = it }, label, isError = error != null, supporting = error)
            else OutlinedTextField(
                v, { v = it }, label = { Text(label) }, modifier = Modifier.fillMaxWidth(),
                isError = error != null, supportingText = error?.let { { Text(it) } },
            )
        },
        confirmButton = { TextButton(onClick = { onConfirm(v) }, enabled = v.isNotEmpty() && !busy) { Text(confirm) } },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
    )
}

/** A sheet to choose one or several keys. */
@Composable
fun KeyPickerSheet(
    title: String,
    keys: List<KeyInfo>,
    selected: Set<String>,
    multi: Boolean,
    onDismiss: () -> Unit,
    onDone: (Set<String>) -> Unit,
) {
    val sheet = rememberModalBottomSheetState(skipPartiallyExpanded = true)
    val sel = remember { mutableStateListOf<String>().apply { addAll(selected) } }
    ModalBottomSheet(onDismissRequest = onDismiss, sheetState = sheet) {
        Column(Modifier.padding(bottom = 16.dp)) {
            Row(Modifier.fillMaxWidth().padding(horizontal = 24.dp), verticalAlignment = Alignment.CenterVertically) {
                Text(title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.weight(1f))
                if (multi) TextButton(onClick = { onDone(sel.toSet()) }) {
                    Icon(Icons.Outlined.Check, null); Spacer(Modifier.width(4.dp)); Text(str(Res.string.picker_done, sel.size))
                }
            }
            if (keys.isEmpty()) {
                Text(str(Res.string.picker_no_keys), Modifier.padding(24.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            LazyColumn(contentPadding = PaddingValues(vertical = 8.dp)) {
                items(keys, key = { it.fingerprint }) { k ->
                    val on = k.fingerprint in sel
                    val toggle: () -> Unit = {
                        if (multi) { if (on) sel.remove(k.fingerprint) else sel.add(k.fingerprint) }
                        else onDone(setOf(k.fingerprint))
                    }
                    KeyRow(k, onClick = toggle, trailing = {
                        if (multi) Checkbox(on, { toggle() }) else RadioButton(on, { toggle() })
                    })
                }
            }
        }
    }
}

@Composable
fun ConfirmDialog(
    title: String, text: String, confirm: String, destructive: Boolean = false,
    onDismiss: () -> Unit, onConfirm: () -> Unit, extra: @Composable ColumnScope.() -> Unit = {},
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(title) },
        text = { Column { Text(text); extra() } },
        confirmButton = {
            TextButton(onClick = onConfirm) {
                Text(confirm, color = if (destructive) MaterialTheme.colorScheme.error else Color.Unspecified)
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_cancel)) } },
    )
}
