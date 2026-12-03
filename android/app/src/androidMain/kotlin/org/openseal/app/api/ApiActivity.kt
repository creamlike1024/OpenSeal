package org.openseal.app.api

import org.openseal.app.res.*
import org.openseal.app.str
import android.content.Intent
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.snapshotFlow
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.IntentCompat
import androidx.lifecycle.lifecycleScope
import kotlinx.coroutines.flow.first
import org.openseal.app.AndroidCards
import org.openseal.app.AndroidFiles
import org.openseal.app.AndroidPlatform
import org.openseal.app.AppState
import org.openseal.app.LocalApp
import org.openseal.app.core.SealClient
import org.openseal.app.core.UnlockKind
import org.openseal.app.goBridge
import org.openseal.app.ui.KeyPickerSheet
import org.openseal.app.ui.NfcPrompt
import org.openseal.app.ui.OpenSealTheme
import org.openseal.app.ui.UnlockHost
import org.openseal.app.ui.rememberUnlocker

/**
 * Asks the user what an OpenPGP API call needs: to allow the app, a
 * passphrase, a key, or a smart card (which it runs the operation on).
 * It returns the call's Intent, completed, for the client to call again.
 */
class ApiActivity : ComponentActivity() {
    private lateinit var state: AppState
    private lateinit var cards: AndroidCards
    private lateinit var core: ApiCore
    private lateinit var data: Intent
    private lateinit var caller: String

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val kind = intent.getStringExtra(EXTRA_KIND)?.let { runCatching { Interaction.valueOf(it) }.getOrNull() }
        val d = IntentCompat.getParcelableExtra(intent, EXTRA_DATA, Intent::class.java)
        val c = intent.getStringExtra(EXTRA_CALLER)
        if (kind == null || d == null || c == null) {
            finish()
            return
        }
        data = d
        caller = c
        val files = AndroidFiles(this)
        cards = AndroidCards(this) { attached -> if (::state.isInitialized) state.cardAttached = attached }
        val client = SealClient(goBridge, files, cards)
        state = AppState(client, AndroidPlatform(this, files), lifecycleScope)
        state.nfcPresent = cards.nfcPresent
        state.nfcEnabled = cards.nfcEnabled
        cards.onNfc = { st, cancel -> runOnUiThread { state.nfcState = st; state.cancelNfc = cancel } }
        cards.refresh()
        core = ApiCore(this, client)
        state.refreshKeys()
        val fpr = intent.getStringExtra(EXTRA_FINGERPRINT)
        val hash = intent.getStringExtra(EXTRA_HASH)
        val label = ApiPermissions(this).label(caller)
        setContent {
            OpenSealTheme {
                CompositionLocalProvider(LocalApp provides state) {
                    when (kind) {
                        Interaction.PERMISSION -> Permission(label)
                        Interaction.PASSPHRASE, Interaction.CARD -> Unlock(label, fpr, hash, kind == Interaction.CARD)
                        Interaction.PICK_SIGN_KEY -> PickSignKey(label)
                        Interaction.PICK_RECIPIENTS -> PickRecipients()
                    }
                    NfcPrompt()
                }
            }
        }
    }

    override fun onResume() {
        super.onResume()
        if (::state.isInitialized) state.nfcEnabled = cards.nfcEnabled
    }

    private fun ok(result: Intent = data) {
        setResult(RESULT_OK, result)
        finish()
    }

    private fun cancel() {
        setResult(RESULT_CANCELED)
        finish()
    }

    @Composable
    private fun Permission(label: String) {
        AlertDialog(
            onDismissRequest = ::cancel,
            title = { Text(str(Res.string.api_allow_title, label)) },
            text = {
                Column {
                    Text(str(Res.string.api_allow_can), style = MaterialTheme.typography.bodyMedium)
                    Text(str(Res.string.api_allow_encrypt_verify), style = MaterialTheme.typography.bodyMedium)
                    Text(str(Res.string.api_allow_sign_decrypt), style = MaterialTheme.typography.bodyMedium)
                    Spacer(Modifier.height(8.dp))
                    Text(
                        str(Res.string.api_allow_note),
                        style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(Modifier.height(8.dp))
                    Text(caller, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            },
            confirmButton = {
                TextButton(onClick = { ApiPermissions(this).allow(caller); ok() }) { Text(str(Res.string.action_allow)) }
            },
            dismissButton = { TextButton(onClick = ::cancel) { Text(str(Res.string.action_deny)) } },
        )
    }

    /** Unlocks a key: caches its passphrase, or runs the call on the card. */
    @Composable
    private fun Unlock(label: String, fpr: String?, hash: String?, card: Boolean) {
        val keys by state.keys.collectAsState()
        val key = keys.firstOrNull { it.fingerprint == fpr }
        val unlocker = rememberUnlocker()
        var started by remember { mutableStateOf(false) }
        var finished by remember { mutableStateOf(false) }
        LaunchedEffect(Unit) {
            // Wait for the key list, then ask.
            snapshotFlow { state.keysLoaded }.first { it }
            val k = state.keys.value.firstOrNull { it.fingerprint == fpr }
            if (k == null || card && hash == null) {
                cancel()
                return@LaunchedEffect
            }
            val purpose = str(Res.string.api_purpose_app, label)
            val prompt = str(Res.string.api_unlock_prompt, label)
            if (card) {
                unlocker.start(k, UnlockKind.CARD, purpose, prompt) { u ->
                    val input = core.requestFile(hash!!)
                    val op = core.prepare(caller, data, input)
                    val out = core.newOutput()
                    val r = core.run(op, u, out, data.getStringExtra(Api.EXTRA_SENDER_ADDRESS))
                    ApiState.putDone(op.hash, ApiState.Done(r, out))
                    input.delete()
                    finished = true
                    ok()
                }
            } else {
                unlocker.start(k, UnlockKind.PASSPHRASE, purpose, prompt) { u ->
                    ApiState.putPassphrase(k.fingerprint, (u as org.openseal.app.core.Unlock.Passphrase).value)
                    finished = true
                    ok()
                }
            }
            started = true
        }
        // Closing the dialog without unlocking cancels the call.
        LaunchedEffect(started, unlocker.request) {
            if (started && unlocker.request == null && !finished) cancel()
        }
        if (key != null) UnlockHost(unlocker)
    }

    @Composable
    private fun PickSignKey(label: String) {
        val keys by state.keys.collectAsState()
        val signers = keys.filter { it.isOwn && it.usable && it.canSign }
        if (!state.keysLoaded) return
        if (signers.isEmpty()) {
            NoKeys(str(Res.string.api_no_signing_key), str(Res.string.api_create_key_first))
            return
        }
        val pre = data.getLongExtra(Api.EXTRA_PRESELECT_KEY_ID, 0L).takeIf { it != 0L }?.let(::keyIdHex)
        val want = data.getStringExtra(Api.EXTRA_USER_ID)?.let(::emailOf)
        val selected = signers.firstOrNull { it.keyId == pre }
            ?: signers.firstOrNull { k -> want != null && k.userIds.any { it.email.equals(want, true) } }
        KeyPickerSheet(str(Res.string.api_pick_sign_key, label), signers, setOfNotNull(selected?.fingerprint), multi = false, onDismiss = ::cancel) { s ->
            val k = signers.firstOrNull { it.fingerprint in s } ?: return@KeyPickerSheet cancel()
            ok(Intent(data).putExtra(Api.EXTRA_SIGN_KEY_ID, keyIdLong(k.keyId)))
        }
    }

    @Composable
    private fun PickRecipients() {
        val keys by state.keys.collectAsState()
        if (!state.keysLoaded) return
        val candidates = keys.filter { it.usable && it.canEncrypt }
        val uids = data.getStringArrayExtra(Api.EXTRA_USER_IDS).orEmpty()
        val ids = data.getLongArrayExtra(Api.EXTRA_KEY_IDS)?.map(::keyIdHex).orEmpty()
        val found = mutableSetOf<String>()
        val missing = mutableListOf<String>()
        for (u in uids) {
            val email = emailOf(u)
            val k = candidates.filter { c -> c.userIds.any { it.email.equals(email, true) && !it.revoked } }.maxByOrNull { it.created }
            if (k == null) missing += email else found += k.fingerprint
        }
        candidates.filter { it.keyId in ids }.forEach { found += it.fingerprint }
        val title = if (missing.isEmpty()) str(Res.string.api_pick_recipient_keys) else str(Res.string.api_missing_keys, missing.joinToString(str(Res.string.list_separator)))
        KeyPickerSheet(title, candidates, found, multi = true, onDismiss = ::cancel) { s ->
            val chosen = candidates.filter { it.fingerprint in s }
            if (chosen.isEmpty()) return@KeyPickerSheet cancel()
            ok(Intent(data).putExtra(Api.EXTRA_KEY_IDS_SELECTED, chosen.map { keyIdLong(it.keyId) }.toLongArray()))
        }
    }

    @Composable
    private fun NoKeys(title: String, text: String) {
        AlertDialog(
            onDismissRequest = ::cancel,
            title = { Text(title, fontWeight = FontWeight.SemiBold) },
            text = { Text(text) },
            confirmButton = { TextButton(onClick = ::cancel) { Text(str(Res.string.action_ok)) } },
        )
    }

    companion object {
        const val EXTRA_KIND = "openseal.kind"
        const val EXTRA_CALLER = "openseal.caller"
        const val EXTRA_DATA = "openseal.data"
        const val EXTRA_FINGERPRINT = "openseal.fingerprint"
        const val EXTRA_HASH = "openseal.hash"
    }
}

