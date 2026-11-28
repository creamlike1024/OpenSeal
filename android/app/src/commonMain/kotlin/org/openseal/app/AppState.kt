package org.openseal.app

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
    /** Writes text to a document created with [createFile]. */
    suspend fun writeText(ref: FileRef, text: String)
}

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

    fun myKeys(): List<KeyInfo> = keys.value.filter { it.hasSecret }
    fun key(fpr: String?): KeyInfo? = fpr?.let { f -> keys.value.firstOrNull { it.fingerprint == f } }
}

val LocalApp = staticCompositionLocalOf<AppState> { error("no AppState") }

/** A user-facing message for an error from the core or the platform. */
fun errorText(t: Throwable): String = when (t) {
    is SealException -> when (t.code) {
        "bad_passphrase" -> "密码错误"
        "key_not_found" -> "找不到该密钥"
        "no_secret" -> "该密钥没有可用的私钥"
        "no_keys" -> "没有找到 OpenPGP 密钥"
        "no_recipients" -> "请至少选择一个收件人或设置密码"
        "no_decrypt_key" -> "没有可以解密此消息的私钥或密码"
        "corrupt" -> "数据已损坏或被篡改，已丢弃输出"
        "too_large" -> "内容太大，无法用此方式处理"
        "invalid_input" -> "无法识别的输入：${t.message}"
        else -> t.message ?: "未知错误"
    }
    else -> t.message ?: t.toString()
}
