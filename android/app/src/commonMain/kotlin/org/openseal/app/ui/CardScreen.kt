package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.clickable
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
    var dialog by remember { mutableStateOf<String?>(null) }

    fun load() {
        if (busy) return
        busy = true
        error = null
        scope.launch {
            runCatching { app.client.readCard() }
                .onSuccess { read = it; app.refreshKeys() }
                .onFailure { e ->
                    // Over NFC, a cancelled wait just leaves the screen as it was.
                    if ((e as? org.openseal.app.core.SealException)?.code != "nfc_cancelled") error = errorText(e)
                }
            busy = false
        }
    }

    fun updated(r: org.openseal.app.core.CardKeyResult, msg: String) {
        dialog = null
        read = CardRead(r.card, r.keys)
        app.refreshKeys()
        app.toast(msg)
    }

    // Read whenever a card is plugged in; forget it when it is pulled out.
    // A card read over NFC stays on screen until read again.
    LaunchedEffect(app.cardAttached, app.cardEvents) {
        if (app.cardAttached) load() else { read = null; error = null }
    }

    ScreenScaffold(
        str(Res.string.tab_card),
        actions = { if (app.cardReachable && read != null) IconButton(onClick = ::load, enabled = !busy) { Icon(Icons.Outlined.Refresh, str(Res.string.action_reread)) } },
    ) { pad ->
        val r = read
        when {
            r == null && !app.cardAttached -> Placeholder(Modifier.padding(pad), error, onNfc = ::load)
            r == null -> Box(Modifier.fillMaxSize().padding(pad).padding(32.dp), contentAlignment = Alignment.Center) {
                if (error != null) Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    Text(error!!, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.error)
                    Spacer(Modifier.height(16.dp))
                    FilledTonalButton(onClick = ::load) { Text(str(Res.string.action_retry)) }
                } else Column(horizontalAlignment = Alignment.CenterHorizontally) {
                    CircularProgressIndicator()
                    Spacer(Modifier.height(16.dp))
                    Text(str(Res.string.card_reading), color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            else -> FormColumn(pad) {
                CardDetails(r, nav, onImport = { scope.launch { app.platform.pickFile()?.let { importing = Input.File(it) } } })
                CardManagement(r, onAction = { dialog = it })
            }
        }
    }
    val r = read
    if (r != null) when (dialog) {
        "pin" -> ChangeCardPinDialog("user", { dialog = null }) { updated(it, str(Res.string.card_pin_changed)) }
        "admin" -> ChangeCardPinDialog("admin", { dialog = null }) { updated(it, str(Res.string.card_admin_pin_changed)) }
        "unblock" -> UnblockPinDialog(r.card.resetRetries > 0, { dialog = null }) { updated(it, str(Res.string.card_pin_reset)) }
        "generate" -> GenerateOnCardDialog(r, { dialog = null }) { res ->
            updated(res, str(Res.string.card_keys_generated))
            res.key?.let { nav.navigate(KeyDetailRoute(it.fingerprint)) }
        }
        "reset" -> ResetCardDialog(r.card.serial, r.card.adminRetries, { dialog = null }) { updated(it, str(Res.string.card_reset_done)) }
    }
    importing?.let { input ->
        ImportFlow(input, onDone = { importing = null; load() }, onCancel = { importing = null })
    }
}

@Composable
private fun Placeholder(modifier: Modifier, error: String?, onNfc: () -> Unit) {
    val app = LocalApp.current
    Column(
        modifier.fillMaxSize().padding(32.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Icon(AppIcons.Usb, null, Modifier.size(64.dp), tint = MaterialTheme.colorScheme.primary)
        Spacer(Modifier.height(16.dp))
        Text(str(Res.string.card_insert_title), style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            str(Res.string.card_insert_text) +
                if (app.nfcPresent) str(Res.string.card_insert_nfc) else "",
            textAlign = TextAlign.Center,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (app.nfcPresent) {
            Spacer(Modifier.height(24.dp))
            FilledTonalButton(onClick = onNfc, enabled = app.nfcEnabled) { Text(str(Res.string.card_read_nfc)) }
            if (!app.nfcEnabled) Text(str(Res.string.card_nfc_off), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
        error?.let {
            Spacer(Modifier.height(12.dp))
            Text(it, textAlign = TextAlign.Center, color = MaterialTheme.colorScheme.error)
        }
    }
}

private val slotNames get() = mapOf("sign" to str(Res.string.action_sign), "decrypt" to str(Res.string.action_encrypt), "auth" to str(Res.string.slot_auth))
private val touchNames get() = mapOf("off" to str(Res.string.touch_off), "on" to str(Res.string.touch_on), "fixed" to str(Res.string.touch_fixed), "cached" to str(Res.string.touch_cached), "cached_fixed" to str(Res.string.touch_cached_fixed))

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
                Text(str(Res.string.card_serial_version, c.serial, c.version), color = MaterialTheme.colorScheme.onPrimaryContainer)
                c.cardholder?.takeIf { it.isNotBlank() }?.let {
                    Text(str(Res.string.card_holder, it), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onPrimaryContainer)
                }
            }
        }
    }

    SectionTitle(str(Res.string.tab_keys))
    if (r.keys.isNotEmpty()) {
        r.keys.forEach { k -> KeyRow(k, onClick = { nav.navigate(KeyDetailRoute(k.fingerprint)) }) }
        Text(
            str(Res.string.card_used_for_ops),
            style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    } else if (c.keys.any { it.present }) {
        Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp)) {
                Text(str(Res.string.card_no_public_key), style = MaterialTheme.typography.titleSmall)
                Text(
                    str(Res.string.card_no_public_key_text),
                    style = MaterialTheme.typography.bodyMedium,
                )
                c.url?.takeIf { it.isNotBlank() }?.let { url ->
                    Spacer(Modifier.height(8.dp))
                    Text(str(Res.string.card_pubkey_url), style = MaterialTheme.typography.bodySmall)
                    Text(url, style = MaterialTheme.typography.bodySmall.copy(fontFamily = FontFamily.Monospace))
                }
                Row(Modifier.padding(top = 8.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    FilledTonalButton(onClick = onImport) { Text(str(Res.string.action_import_public_key)) }
                    c.url?.takeIf { it.isNotBlank() }?.let { url ->
                        androidx.compose.material3.TextButton(onClick = { app.platform.copyToClipboard(str(Res.string.card_pubkey_url_label), url); app.toast(str(Res.string.msg_copied)) }) { Text(str(Res.string.action_copy_url)) }
                    }
                }
            }
        }
    } else {
        Text(str(Res.string.card_no_keys), color = MaterialTheme.colorScheme.onSurfaceVariant)
    }

    SectionTitle(str(Res.string.card_slots))
    c.keys.forEachIndexed { i, s ->
        if (i > 0) HorizontalDivider()
        SlotRow(s)
    }

    SectionTitle("PIN")
    RetryRow("PIN", c.pinRetries, str(Res.string.card_pin_use))
    RetryRow(str(Res.string.card_admin_pin), c.adminRetries, str(Res.string.card_admin_pin_use))
    if (c.resetRetries > 0) RetryRow(str(Res.string.card_reset_code), c.resetRetries, str(Res.string.card_reset_code_use))
    Spacer(Modifier.height(8.dp))
    Text(str(Res.string.card_sig_counter, c.signatureCounter), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
}

@Composable
private fun SlotRow(s: CardKeySlot) {
    Column(Modifier.fillMaxWidth().padding(vertical = 10.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(slotNames[s.slot] ?: s.slot, style = MaterialTheme.typography.bodyLarge, modifier = Modifier.width(56.dp))
            Text(if (s.present) s.algorithm else str(Res.string.card_slot_empty), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f),
                color = if (s.present) Color.Unspecified else MaterialTheme.colorScheme.onSurfaceVariant)
            if (s.present && s.origin == "generated") SmallBadge(str(Res.string.card_generated_on_card))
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
        Text(if (retries == 0) str(Res.string.card_locked) else str(Res.string.card_tries_left, retries), color = color, style = MaterialTheme.typography.bodyMedium)
    }
}

@Composable
private fun CardManagement(r: CardRead, onAction: (String) -> Unit) {
    val c = r.card
    SectionTitle(str(Res.string.card_manage))
    @Composable
    fun item(title: String, subtitle: String, action: String, danger: Boolean = false) =
        androidx.compose.material3.ListItem(
            modifier = Modifier.clickable { onAction(action) },
            headlineContent = { Text(title, color = if (danger) MaterialTheme.colorScheme.error else Color.Unspecified) },
            supportingContent = { Text(subtitle) },
            colors = androidx.compose.material3.ListItemDefaults.colors(containerColor = Color.Transparent),
        )
    item(str(Res.string.card_change_pin), str(Res.string.card_manage_pin_hint), "pin")
    item(str(Res.string.card_change_admin_pin), str(Res.string.card_admin_pin_use), "admin")
    if (c.pinRetries < 3) item(str(Res.string.card_unblock_pin), if (c.pinRetries == 0) str(Res.string.card_manage_unblock_blocked) else str(Res.string.card_manage_unblock), "unblock")
    item(str(Res.string.card_generate_title), str(Res.string.card_manage_generate_hint), "generate")
    item(str(Res.string.card_factory_reset), str(Res.string.card_factory_reset_hint), "reset", danger = true)
    Text(
        str(Res.string.card_move_hint),
        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
        modifier = Modifier.padding(top = 8.dp),
    )
}
