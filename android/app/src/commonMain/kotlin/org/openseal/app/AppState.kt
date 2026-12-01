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
    fun nowSeconds(): Long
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
        "bad_passphrase" -> "密码错误"
        "key_not_found" -> "找不到该密钥"
        "no_secret" -> "该密钥没有可用的私钥"
        "no_keys" -> "没有找到 OpenPGP 密钥"
        "no_recipients" -> "请至少选择一个收件人或设置密码"
        "no_decrypt_key" -> "没有可以解密此消息的私钥或密码"
        "corrupt" -> "数据已损坏或被篡改，已丢弃输出"
        "too_large" -> "内容太大，无法用此方式处理"
        "invalid_input" -> "无法识别的输入：${t.message}"
        "no_card" -> "未检测到智能卡，请插入后再试"
        "usb_denied" -> "没有获得访问 USB 设备的权限"
        "wrong_pin" -> t.retries?.takeIf { it >= 0 }?.let { "PIN 错误，还剩 $it 次机会" } ?: "PIN 错误"
        "pin_blocked" -> "PIN 已锁定，需要用重置码或管理员 PIN 解锁"
        "pin_required" -> "智能卡需要 PIN"
        "wrong_card" -> "插入的不是这个密钥所在的智能卡"
        "not_on_card" -> "这张智能卡上没有该密钥"
        "card_removed" -> "智能卡被拔出了"
        "card_busy" -> "智能卡正被其他应用使用"
        "card_timeout" -> "智能卡没有响应。如果它在闪烁，请触摸它"
        "no_openpgp" -> "这张卡上没有 OpenPGP 应用"
        "no_ccid" -> "这个 USB 设备不是智能卡读卡器"
        "card_unsupported" -> "此平台不支持智能卡"
        "card_error" -> "智能卡出错：${t.message}"
        "nfc_disabled" -> "NFC 已关闭，请在系统设置中打开，或通过 USB 连接智能卡"
        "nfc_lost" -> "卡片离开了感应区，请贴紧后重试"
        "nfc_cancelled" -> "已取消"
        "cancelled" -> "已取消。如果智能卡还在闪烁，它会在约 15 秒后自行停止；这期间触摸它不会产生任何被使用的签名"
        "wrong_admin_pin" -> t.retries?.takeIf { it >= 0 }?.let { "管理员 PIN 错误，还剩 $it 次机会" } ?: "管理员 PIN 错误"
        "wrong_reset_code" -> t.retries?.takeIf { it >= 0 }?.let { "重置码错误，还剩 $it 次机会" } ?: "重置码错误"
        "pin_too_short" -> "新 PIN 太短：PIN 至少 6 位，管理员 PIN 至少 8 位"
        "card_has_keys" -> "卡上已经有密钥"
        "card_unsupported_key" -> "这个密钥的算法不能放到智能卡上"
        "kdf_unsupported" -> "这张卡启用了 PIN 哈希（KDF），暂不支持"
        else -> t.message ?: "未知错误"
    }
    else -> t.message ?: t.toString()
}
