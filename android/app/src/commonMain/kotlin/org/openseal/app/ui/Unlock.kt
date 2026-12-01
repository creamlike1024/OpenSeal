package org.openseal.app.ui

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
    internal class Request(val key: KeyInfo, val kind: UnlockKind, val purpose: String, val op: suspend (Unlock) -> Unit)

    internal var request by mutableStateOf<Request?>(null)

    /** Unlocks [key] for signing ([sign]) or decrypting, then runs [op]. */
    fun start(key: KeyInfo, sign: Boolean, purpose: String, op: suspend (Unlock) -> Unit) =
        start(key, key.unlockKind(sign), purpose, op)

    /** Unlocks [key] as [kind] says, then runs [op]. */
    fun start(key: KeyInfo, kind: UnlockKind, purpose: String, op: suspend (Unlock) -> Unit) {
        when (kind) {
            UnlockKind.NONE -> plain { op(Unlock.None) }
            else -> request = Request(key, kind, purpose, op)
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
                    "bad_passphrase" -> error = "密码错误"
                    "wrong_pin" -> {
                        val n = e.retries ?: -1
                        error = if (n >= 0) "PIN 错误，还剩 $n 次机会" else "PIN 错误"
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
        title = { Text(if (card) "输入智能卡 PIN" else "输入密码") },
        text = {
            Column {
                Text("${req.purpose}需要使用私钥：", style = MaterialTheme.typography.bodyMedium)
                Text(
                    req.key.displayName + (req.key.email.takeIf { it.isNotBlank() }?.let { " <$it>" } ?: ""),
                    style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold,
                )
                if (card) {
                    Text(
                        "私钥在智能卡上" + (req.key.cardSerial?.let { "（序列号 $it）" } ?: "") +
                            if (app.nfcEnabled) "。请插入它，或确定后贴在手机背面（NFC）。" else "。请插入它。",
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                    if (!app.cardReachable) Text(
                        "未检测到智能卡", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                    )
                }
                Spacer(Modifier.padding(top = 12.dp))
                PasswordField(
                    secret, { secret = it; error = null }, if (card) "PIN" else "密码",
                    isError = error != null, supporting = error,
                )
                if (lastTry) Text(
                    "再输错一次 PIN 就会被锁定。请确认 PIN 后再试，或改用 GnuPG / YubiKey Manager 检查。",
                    style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error,
                )
                if (busy && card) Row(Modifier.padding(top = 12.dp), verticalAlignment = Alignment.CenterVertically) {
                    CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    Spacer(Modifier.width(8.dp))
                    Text("正在使用智能卡…如果它在闪烁，请触摸它", style = MaterialTheme.typography.bodySmall)
                }
            }
        },
        confirmButton = {
            TextButton(onClick = ::submit, enabled = !busy && secret.isNotEmpty() && !lastTry) {
                Text(if (busy) "处理中…" else "确定")
            }
        },
        dismissButton = {
            // While the card works (or waits for a touch), cancel stops it.
            TextButton(
                onClick = { if (busy) scope.launch { runCatching { app.client.cancelCard() } } else unlocker.request = null },
                enabled = !busy || card,
            ) { Text("取消") }
        },
    )
}
