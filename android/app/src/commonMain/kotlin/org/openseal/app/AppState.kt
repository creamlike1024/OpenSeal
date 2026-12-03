package org.openseal.app

import org.openseal.app.res.*
import androidx.compose.material3.SnackbarHostState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.openseal.app.core.FileRef
import org.openseal.app.core.Input
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SealClient
import org.openseal.app.core.SealException

/** Services only the platform can provide. */
interface Platform {
    /** Lets the user pick a document; null when cancelled. */
    suspend fun pickFile(): FileRef?
    /** Lets the user choose where to save a new document; null when cancelled. */
    suspend fun createFile(suggestedName: String): FileRef?
    fun shareText(text: String, subject: String)
    fun shareFile(ref: FileRef)
    fun copyToClipboard(label: String, text: String, sensitive: Boolean = false)
    fun readClipboard(): String?
    fun formatDate(epochSeconds: Long): String
    fun formatDateTime(epochSeconds: Long): String
    fun formatSize(bytes: Long): String
    fun nowSeconds(): Long
    /** The app's version name, as users see it. */
    val appVersion: String
    /** Apps allowed to use the OpenPGP API: package and label. */
    fun apiApps(): List<Pair<String, String>>
    fun revokeApiApp(pkg: String)
    /** Forgets the passphrases the OpenPGP API keeps unlocked. */
    fun forgetApiPassphrases()
    /** An HTTPS GET: the status and body, or null when the server is unreachable. */
    suspend fun httpGet(url: String): HttpResponse?
    fun sha1(data: ByteArray): ByteArray
    /** The same moment [years] calendar years later. */
    fun plusYears(epochSeconds: Long, years: Int): Long
    /** Writes text to a document created with [createFile]. */
    suspend fun writeText(ref: FileRef, text: String)
}

enum class NfcState { IDLE, WAITING, ACTIVE }

class HttpResponse(val status: Int, val body: ByteArray)

/** An input another app handed to us (share sheet or "open with"). */
data class Incoming(val input: Input, val id: Long)

class AppState(
    val client: SealClient,
    val platform: Platform,
    private val scope: CoroutineScope,
) {
    val snackbar = SnackbarHostState()

    private val _keys = MutableStateFlow<List<KeyInfo>>(emptyList())
    val keys: StateFlow<List<KeyInfo>> = _keys

    var keysLoaded by mutableStateOf(false)
        private set

    /** Input waiting to be picked up by the screen it was routed to. */
    var pendingInput: Input? = null

    /** Recipients to preselect on the next encryption ("encrypt to this key"). */
    var pendingRecipients: List<String>? = null

    /** Whether a smart card reader or token is plugged in (set by the platform). */
    var cardAttached by mutableStateOf(false)

    /** Whether the phone has NFC, and whether it is switched on. */
    var nfcPresent by mutableStateOf(false)
    var nfcEnabled by mutableStateOf(false)

    /** The NFC prompt: waiting for a card to be held to the phone, or talking to it. */
    var nfcState by mutableStateOf(NfcState.IDLE)
    var cancelNfc: (() -> Unit)? = null

    /** A card is reachable: plugged in, or NFC can read one. */
    val cardReachable: Boolean get() = cardAttached || nfcEnabled

    /** Bumped when a card is plugged in, so screens can re-read it. */
    var cardEvents by mutableStateOf(0)

    /** Bumped when the app was opened by plugging in a card: show the card tab. */
    var openCards by mutableStateOf(0)

    var incoming by mutableStateOf<Incoming?>(null)
    private var incomingSeq = 0L

    fun refreshKeys() {
        scope.launch {
            runCatching { client.listKeys() }
                .onSuccess { _keys.value = it }
                .onFailure { toast(errorText(it)) }
            keysLoaded = true
        }
    }

    fun receive(input: Input) {
        incoming = Incoming(input, ++incomingSeq)
    }

    fun takePending(): Input? = pendingInput.also { pendingInput = null }

    fun toast(msg: String) {
        scope.launch { snackbar.showSnackbar(msg) }
    }

    fun myKeys(): List<KeyInfo> = keys.value.filter { it.isOwn }
    fun key(fpr: String?): KeyInfo? = fpr?.let { f -> keys.value.firstOrNull { it.fingerprint == f } }
}

val LocalApp = staticCompositionLocalOf<AppState> { error("no AppState") }

/** A user-facing message for an error from the core or the platform. */
fun errorText(t: Throwable): String = when (t) {
    is SealException -> when (t.code) {
        "bad_passphrase" -> str(Res.string.error_bad_passphrase)
        "key_not_found" -> str(Res.string.error_key_not_found)
        "no_secret" -> str(Res.string.error_no_secret)
        "no_keys" -> str(Res.string.error_no_keys)
        "no_recipients" -> str(Res.string.error_no_recipients)
        "no_decrypt_key" -> str(Res.string.error_no_decrypt_key)
        "corrupt" -> str(Res.string.error_corrupt)
        "too_large" -> str(Res.string.error_too_large)
        "invalid_input" -> str(Res.string.error_invalid_input, t.message)
        "no_card" -> str(Res.string.error_no_card)
        "usb_denied" -> str(Res.string.error_usb_denied)
        "wrong_pin" -> t.retries?.takeIf { it >= 0 }?.let { str(Res.string.error_wrong_pin_retries, it) } ?: str(Res.string.error_wrong_pin)
        "pin_blocked" -> str(Res.string.error_pin_blocked)
        "pin_required" -> str(Res.string.error_pin_required)
        "wrong_card" -> str(Res.string.error_wrong_card)
        "not_on_card" -> str(Res.string.error_not_on_card)
        "card_removed" -> str(Res.string.error_card_removed)
        "card_busy" -> str(Res.string.error_card_busy)
        "card_timeout" -> str(Res.string.error_card_timeout)
        "no_openpgp" -> str(Res.string.error_no_openpgp)
        "no_ccid" -> str(Res.string.error_no_ccid)
        "card_unsupported" -> str(Res.string.error_card_unsupported)
        "card_error" -> str(Res.string.error_card_error, t.message)
        "nfc_disabled" -> str(Res.string.error_nfc_disabled)
        "nfc_lost" -> str(Res.string.error_nfc_lost)
        "nfc_cancelled" -> str(Res.string.msg_cancelled)
        "cancelled" -> str(Res.string.error_cancelled_card)
        "wrong_admin_pin" -> t.retries?.takeIf { it >= 0 }?.let { str(Res.string.error_wrong_admin_pin_retries, it) } ?: str(Res.string.error_wrong_admin_pin)
        "wrong_reset_code" -> t.retries?.takeIf { it >= 0 }?.let { str(Res.string.error_wrong_reset_code_retries, it) } ?: str(Res.string.error_wrong_reset_code)
        "pin_too_short" -> str(Res.string.error_pin_too_short)
        "card_has_keys" -> str(Res.string.error_card_has_keys)
        "card_unsupported_key" -> str(Res.string.error_card_unsupported_key)
        "kdf_unsupported" -> str(Res.string.error_kdf_unsupported)
        else -> t.message ?: str(Res.string.error_unknown)
    }
    else -> t.message ?: t.toString()
}
