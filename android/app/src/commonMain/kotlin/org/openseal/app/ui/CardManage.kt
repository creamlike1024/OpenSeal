package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.CardKeyResult
import org.openseal.app.core.CardRead
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SealException
import org.openseal.app.errorText

val DEFAULT_PIN_HINT: String get() = str(Res.string.card_default_pins)

/** Errors that leave a card dialog open for another try. */
private val retryable = setOf(
    "wrong_pin", "wrong_admin_pin", "wrong_reset_code", "pin_too_short", "bad_passphrase",
    "no_card", "usb_denied", "card_removed", "card_busy", "card_timeout", "nfc_disabled", "nfc_lost", "nfc_cancelled", "cancelled",
)

/**
 * A dialog that runs one card operation: it stays open while busy, shows
 * errors the user can fix in place, and closes on success.
 */
@Composable
fun CardOpDialog(
    title: String,
    confirm: String,
    enabled: Boolean,
    destructive: Boolean = false,
    onDismiss: () -> Unit,
    onDone: (CardKeyResult) -> Unit,
    run: suspend () -> CardKeyResult,
    /** Lets a dialog handle an error itself (true: handled). */
    onError: (SealException) -> Boolean = { false },
    content: @Composable ColumnScope.() -> Unit,
) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                content()
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
                if (busy) Text(str(Res.string.card_working), style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            TextButton(
                enabled = enabled && !busy,
                onClick = {
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            onDone(run())
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: SealException) {
                            if (!onError(e)) {
                                if (e.code in retryable) error = errorText(e)
                                else { onDismiss(); app.toast(errorText(e)) }
                            }
                        } catch (e: Exception) {
                            onDismiss(); app.toast(errorText(e))
                        } finally {
                            busy = false
                        }
                    }
                },
            ) { Text(if (busy) str(Res.string.msg_working) else confirm, color = if (destructive) MaterialTheme.colorScheme.error else Color.Unspecified) }
        },
        dismissButton = {
            TextButton(onClick = { if (busy) scope.launch { runCatching { app.client.cancelCard() } } else onDismiss() }) { Text(str(Res.string.action_cancel)) }
        },
    )
}

@Composable
private fun Hint(text: String) =
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
private fun CheckRow(checked: Boolean, onChange: (Boolean) -> Unit, text: String) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }, verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked, onChange)
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

private fun newPinError(pin: String, confirm: String, min: Int): String? = when {
    pin.isNotEmpty() && pin.length < min -> str(Res.string.pin_min_length, min)
    confirm.isNotEmpty() && confirm != pin -> str(Res.string.pin_mismatch)
    else -> null
}

/** which: "user" or "admin" */
@Composable
fun ChangeCardPinDialog(which: String, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    val admin = which == "admin"
    val min = if (admin) 8 else 6
    var old by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val err = newPinError(new, confirm, min)
    CardOpDialog(
        title = if (admin) str(Res.string.card_change_admin_pin) else str(Res.string.card_change_pin),
        confirm = str(Res.string.action_change),
        enabled = old.isNotEmpty() && new.length >= min && new == confirm,
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.changeCardPin(which, old, new) },
    ) {
        PasswordField(old, { old = it }, if (admin) str(Res.string.card_current_admin_pin) else str(Res.string.card_current_pin))
        PasswordField(new, { new = it }, if (admin) str(Res.string.card_new_admin_pin) else str(Res.string.card_new_pin), isError = new.isNotEmpty() && new.length < min,
            supporting = if (new.isNotEmpty() && new.length < min) str(Res.string.pin_min_length, min) else null)
        PasswordField(confirm, { confirm = it }, str(Res.string.card_confirm_new_pin), isError = err == str(Res.string.pin_mismatch),
            supporting = if (err == str(Res.string.pin_mismatch)) err else null)
        Hint(DEFAULT_PIN_HINT + if (admin) "" else str(Res.string.card_pin_blocks_after))
    }
}

@Composable
fun UnblockPinDialog(hasResetCode: Boolean, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    var useReset by remember { mutableStateOf(false) }
    var secret by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    CardOpDialog(
        title = str(Res.string.card_unblock_pin),
        confirm = str(Res.string.card_set_new_pin),
        enabled = secret.isNotEmpty() && new.length >= 6 && new == confirm,
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.unblockCardPin(if (useReset) null else secret, if (useReset) secret else null, new) },
    ) {
        Hint(str(Res.string.card_unblock_text))
        if (hasResetCode) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(!useReset, { useReset = false; secret = "" }); Text(str(Res.string.card_admin_pin))
                RadioButton(useReset, { useReset = true; secret = "" }); Text(str(Res.string.card_reset_code))
            }
        }
        PasswordField(secret, { secret = it }, if (useReset) str(Res.string.card_reset_code) else str(Res.string.card_admin_pin))
        PasswordField(new, { new = it }, str(Res.string.card_new_pin), supporting = if (new.isNotEmpty() && new.length < 6) str(Res.string.pin_min_6) else null,
            isError = new.isNotEmpty() && new.length < 6)
        PasswordField(confirm, { confirm = it }, str(Res.string.card_confirm_new_pin), isError = confirm.isNotEmpty() && confirm != new)
    }
}

@Composable
fun ResetCardDialog(serial: String, adminRetries: Int, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    // With the admin PIN already blocked, forgetting it is the only way.
    var forgot by remember { mutableStateOf(adminRetries == 0) }
    var admin by remember { mutableStateOf("") }
    var ack by remember { mutableStateOf(false) }
    CardOpDialog(
        title = str(Res.string.card_reset_title),
        confirm = str(Res.string.card_reset_confirm),
        destructive = true,
        enabled = ack && (forgot || admin.isNotEmpty()),
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.resetCard(if (forgot) null else admin) },
    ) {
        Text(
            str(Res.string.card_reset_text, serial) +
                str(Res.string.card_reset_lost_keys),
        )
        Hint(str(Res.string.card_reset_scope))
        if (adminRetries > 0) CheckRow(forgot, { forgot = it; admin = "" }, str(Res.string.card_reset_forgot_admin))
        if (forgot) {
            Text(
                str(Res.string.card_reset_forgot_text, adminRetries) +
                    str(Res.string.card_reset_forgot_warning),
                color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium,
            )
            if (app.nfcEnabled && !app.cardAttached) Hint(str(Res.string.card_reset_nfc_hold))
        } else {
            PasswordField(admin, { admin = it }, str(Res.string.card_admin_pin))
        }
        CheckRow(ack, { ack = it }, str(Res.string.card_reset_ack))
    }
}

private data class CardAlgo(val id: String, val title: String, val desc: String)

private val cardAlgos get() = listOf(
    CardAlgo("curve25519", str(Res.string.card_algo_25519), str(Res.string.card_algo_25519_desc)),
    CardAlgo("rsa4096", "RSA 4096", str(Res.string.card_algo_rsa4096_desc)),
    CardAlgo("rsa2048", "RSA 2048", str(Res.string.card_algo_rsa2048_desc)),
)

@Composable
fun GenerateOnCardDialog(card: CardRead, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    val hasKeys = card.card.keys.any { it.present }
    var name by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var algo by remember { mutableStateOf("curve25519") }
    var admin by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var overwrite by remember { mutableStateOf(false) }
    val emailBad = email.isNotBlank() && !Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(email.trim())
    CardOpDialog(
        title = str(Res.string.card_generate_title),
        confirm = str(Res.string.action_generate),
        enabled = (name.isNotBlank() || email.isNotBlank()) && !emailBad && admin.isNotEmpty() && pin.isNotEmpty() && (!hasKeys || overwrite),
        destructive = hasKeys,
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.generateOnCard(admin, pin, name.trim(), email.trim(), algo, 0, overwrite) },
    ) {
        Hint(str(Res.string.card_generate_text))
        OutlinedTextField(name, { name = it }, label = { Text(str(Res.string.field_name)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next))
        OutlinedTextField(email, { email = it }, label = { Text(str(Res.string.field_email)) }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            isError = emailBad, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Next))
        Text(str(Res.string.field_algorithm), style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 4.dp))
        cardAlgos.forEach { a ->
            Row(Modifier.fillMaxWidth().clickable { algo = a.id }, verticalAlignment = Alignment.CenterVertically) {
                RadioButton(algo == a.id, { algo = a.id })
                Column {
                    Text(a.title, style = MaterialTheme.typography.bodyMedium)
                    Hint(a.desc)
                }
            }
        }
        PasswordField(admin, { admin = it }, str(Res.string.card_admin_pin))
        PasswordField(pin, { pin = it }, "PIN", supporting = str(Res.string.card_pin_for_self_sig))
        Hint(DEFAULT_PIN_HINT)
        if (hasKeys) {
            Text(str(Res.string.card_generate_replace_warning), color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            CheckRow(overwrite, { overwrite = it }, str(Res.string.card_replace_keys))
        }
    }
}

/** Puts a local key's secret parts on a card, as GnuPG's keytocard. */
@Composable
fun MoveToCardDialog(key: KeyInfo, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    var pass by remember { mutableStateOf("") }
    var admin by remember { mutableStateOf("") }
    var deleteLocal by remember { mutableStateOf(true) }
    var overwriteAsked by remember { mutableStateOf(false) }
    var overwrite by remember { mutableStateOf(false) }
    CardOpDialog(
        title = str(Res.string.card_move_title),
        confirm = if (overwriteAsked) str(Res.string.card_move_replace) else str(Res.string.card_move_write),
        destructive = overwriteAsked,
        enabled = (!key.isProtected || pass.isNotEmpty()) && admin.isNotEmpty() && (!overwriteAsked || overwrite),
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.moveKeyToCard(key.fingerprint, pass, admin, deleteLocal, overwrite) },
        onError = { e -> if (e.code == "card_has_keys") { overwriteAsked = true; true } else false },
    ) {
        Text(str(Res.string.card_move_text, key.displayName))
        if (key.isProtected) PasswordField(pass, { pass = it }, str(Res.string.field_key_passphrase))
        PasswordField(admin, { admin = it }, str(Res.string.card_admin_pin_of_card))
        Hint(DEFAULT_PIN_HINT)
        CheckRow(deleteLocal, { deleteLocal = it }, str(Res.string.card_move_delete_local))
        if (deleteLocal) Hint(str(Res.string.card_move_delete_hint))
        if (overwriteAsked) {
            Text(str(Res.string.card_move_replace_warning), color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            CheckRow(overwrite, { overwrite = it }, str(Res.string.card_replace_keys))
        }
        Spacer4()
    }
}

@Composable
private fun Spacer4() = androidx.compose.foundation.layout.Spacer(Modifier.heightIn(min = 4.dp))
