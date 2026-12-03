package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import org.openseal.app.AppState
import org.openseal.app.LocalApp
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SealException
import org.openseal.app.core.Unlock
import org.openseal.app.core.UnlockKind
import org.openseal.app.errorText

/**
 * Runs an operation that needs a secret key, asking first for whatever the
 * key needs: nothing, its passphrase, or the PIN of the card it lives on.
 * A wrong passphrase or PIN keeps the dialog open; other errors close it
 * and show a message.
 */
class Unlocker(private val app: AppState, private val scope: CoroutineScope) {
    internal class Request(val key: KeyInfo, val kind: UnlockKind, val purpose: String, val prompt: String?, val op: suspend (Unlock) -> Unit)

    internal var request by mutableStateOf<Request?>(null)

    /** Unlocks [key] for signing ([sign]) or decrypting, then runs [op]. */
    fun start(key: KeyInfo, sign: Boolean, purpose: String, op: suspend (Unlock) -> Unit) =
        start(key, key.unlockKind(sign), purpose, op = op)

    /**
     * Unlocks [key] as [kind] says, then runs [op]. [purpose] is what the key is
     * needed for (a verb phrase); [prompt], when given, replaces the whole line.
     */
    fun start(key: KeyInfo, kind: UnlockKind, purpose: String, prompt: String? = null, op: suspend (Unlock) -> Unit) {
        when (kind) {
            UnlockKind.NONE -> plain { op(Unlock.None) }
            else -> request = Request(key, kind, purpose, prompt, op)
        }
    }

    /** Runs an operation that needs no secret, reporting its errors. */
    fun plain(op: suspend () -> Unit) {
        scope.launch {
            try {
                op()
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                app.toast(errorText(e))
            }
        }
    }
}

@Composable
fun rememberUnlocker(): Unlocker {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    return remember { Unlocker(app, scope) }
}

@Composable
fun UnlockHost(unlocker: Unlocker) {
    val req = unlocker.request ?: return
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val card = req.kind == UnlockKind.CARD
    var secret by remember(req) { mutableStateOf("") }
    var error by remember(req) { mutableStateOf<String?>(null) }
    var busy by remember(req) { mutableStateOf(false) }
    var lastTry by remember(req) { mutableStateOf(false) }

    fun submit() {
        busy = true
        error = null
        scope.launch {
            try {
                if (!card) app.client.checkPassphrase(req.key.fingerprint, secret)
                req.op(if (card) Unlock.Card(secret, req.key.cardSerial) else Unlock.Passphrase(secret))
                unlocker.request = null
            } catch (e: CancellationException) {
                throw e
            } catch (e: SealException) {
                when (e.code) {
                    "bad_passphrase" -> error = str(Res.string.error_bad_passphrase)
                    "wrong_pin" -> {
                        val n = e.retries ?: -1
                        error = if (n >= 0) str(Res.string.error_wrong_pin_retries, n) else str(Res.string.error_wrong_pin)
                        lastTry = n in 0..1
                    }
                    "no_card", "usb_denied", "wrong_card", "card_removed", "card_busy", "card_timeout", "no_openpgp", "no_ccid",
                    "nfc_disabled", "nfc_lost", "nfc_cancelled", "kdf_unsupported", "cancelled" ->
                        error = errorText(e)
                    else -> { unlocker.request = null; app.toast(errorText(e)) }
                }
            } catch (e: Exception) {
                unlocker.request = null
                app.toast(errorText(e))
            } finally {
                busy = false
            }
        }
    }

    AlertDialog(
        onDismissRequest = { if (!busy) unlocker.request = null },
        icon = { Icon(if (card) AppIcons.Usb else AppIcons.Key, null) },
        title = { Text(if (card) str(Res.string.unlock_card_title) else str(Res.string.passphrase_title)) },
        text = {
            Column {
                Text(req.prompt ?: str(Res.string.unlock_purpose, req.purpose), style = MaterialTheme.typography.bodyMedium)
                Text(
                    req.key.displayName + (req.key.email.takeIf { it.isNotBlank() }?.let { " <$it>" } ?: ""),
                    style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold,
                )
                if (card) {
                    Text(
                        str(Res.string.subkey_secret_on_card) + (req.key.cardSerial?.let { str(Res.string.detail_card_serial, it) } ?: "") +
                            if (app.nfcEnabled) str(Res.string.unlock_insert_or_nfc) else str(Res.string.unlock_insert),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                    if (!app.cardReachable) Text(
                        str(Res.string.unlock_no_card), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                    )
                }
                Spacer(Modifier.padding(top = 12.dp))
                PasswordField(
                    secret, { secret = it; error = null }, if (card) "PIN" else str(Res.string.field_passphrase),
                    isError = error != null, supporting = error,
                )
                if (lastTry) Text(
                    str(Res.string.unlock_last_try),
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                )
                if (busy && card) Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                    Text(str(Res.string.unlock_card_working), style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = ::submit, enabled = !busy && secret.isNotEmpty() && !lastTry) {
                Text(if (busy) str(Res.string.msg_working) else str(Res.string.action_confirm))
            }
        },
        dismissButton = {
            // While the card works (or waits for a touch), cancel stops it.
            TextButton(
                onClick = { if (busy) scope.launch { runCatching { app.client.cancelCard() } } else unlocker.request = null },
                enabled = !busy || card,
            ) { Text(str(Res.string.action_cancel)) }
        },
    )
}
