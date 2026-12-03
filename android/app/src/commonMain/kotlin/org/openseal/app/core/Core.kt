@file:OptIn(kotlin.io.encoding.ExperimentalEncodingApi::class)

package org.openseal.app.core

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.KSerializer
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import kotlinx.serialization.builtins.ListSerializer
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject
import kotlinx.serialization.json.add

// ---- Models mirroring the Go core's JSON ----

@Serializable
data class UserId(
    val raw: String = "",
    val name: String = "",
    val email: String = "",
    val comment: String? = null,
    val primary: Boolean = false,
    val revoked: Boolean = false,
)

@Serializable
data class SubkeyInfo(
    val fingerprint: String,
    val keyId: String,
    val algorithm: String,
    val created: Long = 0,
    val expires: Long = 0,
    val canSign: Boolean = false,
    val canEncrypt: Boolean = false,
    val canAuth: Boolean = false,
    val canCertify: Boolean = false,
    val revoked: Boolean = false,
    val expired: Boolean = false,
    val hasSecret: Boolean = false,
    val onCard: Boolean = false,
    val cardSerial: String? = null,
)

@Serializable
data class KeyInfo(
    val fingerprint: String,
    val keyId: String,
    val version: Int = 4,
    val algorithm: String = "",
    val created: Long = 0,
    val expires: Long = 0,
    val revoked: Boolean = false,
    val expired: Boolean = false,
    val hasSecret: Boolean = false,
    @SerialName("protected") val isProtected: Boolean = false,
    val onCard: Boolean = false,
    val cardSerial: String? = null,
    val canSign: Boolean = false,
    val canEncrypt: Boolean = false,
    val userIds: List<UserId> = emptyList(),
    val subkeys: List<SubkeyInfo> = emptyList(),
) {
    private val primaryUid get() = userIds.firstOrNull()
    val displayName: String
        get() = primaryUid?.let { it.name.ifBlank { it.email.ifBlank { it.raw } } }?.ifBlank { null } ?: "0x$keyId"
    val email: String get() = primaryUid?.email.orEmpty()
    val usable: Boolean get() = !revoked && !expired
    val shortId: String get() = keyId.takeLast(8)

    /** The user's own key: a secret here or on a smart card. */
    val isOwn: Boolean get() = hasSecret || onCard

    /** Whether signing (or decrypting) with this key goes to a smart card. */
    fun usesCard(sign: Boolean): Boolean = subkeys.any {
        it.onCard && !it.hasSecret && !it.revoked && !it.expired && (if (sign) it.canSign else it.canEncrypt)
    }

    /** How this key must be unlocked for an operation, before any input. */
    /** How the primary key, which certifies, must be unlocked. */
    val certifyUnlockKind: UnlockKind
        get() = when {
            subkeys.firstOrNull()?.let { it.onCard && !it.hasSecret } == true -> UnlockKind.CARD
            isProtected -> UnlockKind.PASSPHRASE
            else -> UnlockKind.NONE
        }

    /** Whether the primary key's secret is here or on a card: the key can be re-certified. */
    val canCertify: Boolean get() = subkeys.firstOrNull()?.let { it.hasSecret || it.onCard } == true

    fun unlockKind(sign: Boolean): UnlockKind = when {
        usesCard(sign) -> UnlockKind.CARD
        isProtected -> UnlockKind.PASSPHRASE
        else -> UnlockKind.NONE
    }
}

enum class UnlockKind { NONE, PASSPHRASE, CARD }

/** How a secret key is unlocked for one operation. */
sealed interface Unlock {
    data object None : Unlock
    data class Passphrase(val value: String) : Unlock
    /** A smart card's PIN; [serial] is the card the key lives on. */
    data class Card(val pin: String, val serial: String?) : Unlock
}

@Serializable
data class CardKeySlot(
    val slot: String,
    val present: Boolean = false,
    val algorithm: String = "",
    val fingerprint: String? = null,
    val created: Long = 0,
    val origin: String? = null,
    val touch: String? = null,
)

@Serializable
data class CardInfo(
    val aid: String,
    val version: String = "",
    val manufacturer: String = "",
    val serial: String = "",
    val cardholder: String? = null,
    val url: String? = null,
    val signatureCounter: Int = 0,
    val pinRetries: Int = 0,
    val resetRetries: Int = 0,
    val adminRetries: Int = 0,
    val keys: List<CardKeySlot> = emptyList(),
)

@Serializable
data class CardRead(val card: CardInfo, val keys: List<KeyInfo> = emptyList())

/** Opens the attached smart card for one call; the fd stays the platform's. */
interface CardAccess {
    suspend fun <T> withCard(block: suspend (CardHandle) -> T): T
}

/** How the core reaches a card for one call. */
sealed interface CardHandle {
    /** An open USB device's file descriptor; it stays the platform's. */
    data class Usb(val fd: Int) : CardHandle
    /** A channel registered with the core (NFC). */
    data class Channel(val id: Long) : CardHandle
}

@Serializable
data class CardKeyResult(val card: CardInfo, val keys: List<KeyInfo> = emptyList(), val key: KeyInfo? = null)

@Serializable
data class ImportResult(val key: KeyInfo, val status: String)

@Serializable
data class Recipient(
    val keyId: String,
    val fingerprint: String? = null,
    val userId: String? = null,
    val hasSecret: Boolean = false,
    @SerialName("protected") val isProtected: Boolean = false,
    val onCard: Boolean = false,
    val cardSerial: String? = null,
) {
    val hidden: Boolean get() = keyId.all { it == '0' }
}

@Serializable
data class Inspection(
    /** encrypted, signed, cleartext, signature, public_key, secret_key, literal, unknown */
    val kind: String = "unknown",
    val armored: Boolean = false,
    val recipients: List<Recipient> = emptyList(),
    val symmetric: Boolean = false,
)

@Serializable
data class SigResult(
    /** valid, bad, unknown_key, not_signed */
    val status: String,
    val signerKeyId: String? = null,
    val fingerprint: String? = null,
    val userId: String? = null,
    val created: Long = 0,
    val message: String? = null,
)

@Serializable
data class DecryptResult(val filename: String = "", val signature: SigResult? = null)

// ---- Files ----

/** A document the user picked or created; [uri] is opaque to common code. */
data class FileRef(val uri: String, val name: String, val size: Long? = null)

/** Opens documents as file descriptors that the core takes ownership of. */
interface FileAccess {
    fun openRead(ref: FileRef): Int
    fun openWrite(ref: FileRef): Int
    fun delete(ref: FileRef): Boolean
}

/** What an operation reads: a document or text typed or pasted in the app. */
sealed interface Input {
    data class File(val ref: FileRef) : Input
    data class Text(val text: String) : Input
    /** Binary data held in memory, such as a key downloaded. */
    class Data(val bytes: ByteArray) : Input
}

/** The native core: method name and JSON in, JSON envelope out. */
fun interface CoreBridge {
    fun call(method: String, request: String): String
}

class SealException(val code: String, message: String, val retries: Int? = null) : Exception(message)

/** Result of an operation that may return text instead of writing a file. */
data class OpOutput<T>(val result: T, val text: String?)

class SealClient(private val bridge: CoreBridge, private val files: FileAccess, private val cards: CardAccess) {
    private val json = Json {
        ignoreUnknownKeys = true
        coerceInputValues = true
        explicitNulls = false
    }

    private suspend fun raw(method: String, req: JsonObject): JsonElement = withContext(Dispatchers.Default) {
        val env = json.parseToJsonElement(bridge.call(method, req.toString())).jsonObject
        if (env["ok"]?.jsonPrimitive?.boolean != true) {
            val err = env["error"]?.jsonObject
            throw SealException(
                err?.get("code")?.jsonPrimitive?.content ?: "internal",
                err?.get("message")?.jsonPrimitive?.content ?: "unknown error",
                err?.get("retries")?.jsonPrimitive?.content?.toIntOrNull(),
            )
        }
        env["result"] ?: JsonNull
    }

    private suspend fun <T> call(method: String, ser: KSerializer<T>, build: JsonObjectBuilder.() -> Unit = {}): T =
        json.decodeFromJsonElement(ser, raw(method, buildJsonObject(build)))

    private fun JsonObjectBuilder.input(name: String, input: Input) {
        putJsonObject(name) {
            when (input) {
                is Input.File -> put("fd", files.openRead(input.ref))
                is Input.Text -> put("text", input.text)
                is Input.Data -> put("b64", kotlin.io.encoding.Base64.encode(input.bytes))
            }
        }
    }

    /** Runs an operation writing to [output] (a file) or returning text when null. */
    private suspend fun <T> withOutput(
        method: String,
        ser: KSerializer<T>,
        output: FileRef?,
        build: JsonObjectBuilder.() -> Unit,
    ): OpOutput<T?> {
        try {
            val res = raw(method, buildJsonObject {
                build()
                if (output != null) put("outputFd", files.openWrite(output))
            }).jsonObject
            val r = res["result"]?.takeIf { it !is JsonNull }?.let { json.decodeFromJsonElement(ser, it) }
            return OpOutput(r, res["text"]?.takeIf { it !is JsonNull }?.jsonPrimitive?.content)
        } catch (e: Exception) {
            // Don't leave a half-written or unauthenticated file behind.
            if (output != null) runCatching { files.delete(output) }
            throw e
        }
    }

    suspend fun version(): String = raw("version", JsonObject(emptyMap())).jsonPrimitive.content

    suspend fun listKeys(): List<KeyInfo> = call("keys.list", ListSerializer(KeyInfo.serializer()))

    suspend fun getKey(fpr: String): KeyInfo = call("keys.get", KeyInfo.serializer()) { put("fingerprint", fpr) }

    suspend fun generate(name: String, email: String, passphrase: String, algorithm: String, expiresIn: Long): KeyInfo =
        call("keys.generate", KeyInfo.serializer()) {
            put("name", name); put("email", email); put("passphrase", passphrase)
            put("algorithm", algorithm); put("expiresIn", expiresIn)
        }

    suspend fun importKeys(input: Input, only: List<String>? = null): List<ImportResult> =
        call("keys.import", ListSerializer(ImportResult.serializer())) {
            input("input", input)
            only?.let { o -> putJsonArray("only") { o.forEach { add(it) } } }
        }

    /** What importing [input] would do, without storing anything. */
    suspend fun previewKeys(input: Input): List<ImportResult> =
        call("keys.preview", ListSerializer(ImportResult.serializer())) { input("input", input) }

    suspend fun exportKey(fpr: String, secret: Boolean): String =
        raw("keys.export", buildJsonObject { put("fingerprint", fpr); put("secret", secret) })
            .jsonObject["text"]!!.jsonPrimitive.content

    suspend fun deleteKey(fpr: String, secretOnly: Boolean) {
        raw("keys.delete", buildJsonObject { put("fingerprint", fpr); put("secretOnly", secretOnly) })
    }

    suspend fun checkPassphrase(fpr: String, passphrase: String) {
        raw("keys.checkPassphrase", buildJsonObject { put("fingerprint", fpr); put("passphrase", passphrase) })
    }

    /** expiresAt: Unix seconds, 0 for never. */
    suspend fun setExpiry(fpr: String, unlock: Unlock, expiresAt: Long): KeyInfo =
        unlocked(unlock, "passphrase") { secret ->
            call("keys.setExpiry", KeyInfo.serializer()) {
                put("fingerprint", fpr); put("expiresAt", expiresAt); secret()
            }
        }

    /** Runs a method that certifies with [fpr]'s primary key. */
    private suspend fun <T> certify(method: String, ser: KSerializer<T>, fpr: String, unlock: Unlock, build: JsonObjectBuilder.() -> Unit): T =
        unlocked(unlock, "passphrase") { secret ->
            call(method, ser) { put("fingerprint", fpr); secret(); build() }
        }

    suspend fun addUserId(fpr: String, unlock: Unlock, name: String, email: String): KeyInfo =
        certify("keys.addUserId", KeyInfo.serializer(), fpr, unlock) { put("name", name); put("email", email) }

    suspend fun setPrimaryUserId(fpr: String, unlock: Unlock, userId: String): KeyInfo =
        certify("keys.setPrimaryUserId", KeyInfo.serializer(), fpr, unlock) { put("userId", userId) }

    suspend fun revokeUserId(fpr: String, unlock: Unlock, userId: String): KeyInfo =
        certify("keys.revokeUserId", KeyInfo.serializer(), fpr, unlock) { put("userId", userId) }

    /** reason: 0 none, 1 superseded, 2 compromised, 3 no longer used. */
    suspend fun revokeKey(fpr: String, unlock: Unlock, reason: Int, text: String): KeyInfo =
        certify("keys.revoke", KeyInfo.serializer(), fpr, unlock) { put("reason", reason); put("text", text) }

    suspend fun revocationCert(fpr: String, unlock: Unlock, reason: Int, text: String): String =
        certify("keys.revocationCert", JsonElement.serializer(), fpr, unlock) { put("reason", reason); put("text", text) }
            .jsonObject["text"]!!.jsonPrimitive.content

    suspend fun changePassphrase(fpr: String, old: String, new: String) {
        raw("keys.changePassphrase", buildJsonObject { put("fingerprint", fpr); put("old", old); put("new", new) })
    }

    suspend fun inspect(input: Input): Inspection = call("inspect", Inspection.serializer()) { input("input", input) }

    /** Runs [call] with the secret [unlock] gives: a passphrase field, or a card session. */
    private suspend fun <T> unlocked(unlock: Unlock, passField: String, call: suspend (JsonObjectBuilder.() -> Unit) -> T): T =
        when (unlock) {
            is Unlock.Card -> cards.withCard { h ->
                call {
                    putJsonObject("card") {
                        handle(h); put("pin", unlock.pin)
                        unlock.serial?.let { put("serial", it) }
                    }
                }
            }
            is Unlock.Passphrase -> call { put(passField, unlock.value) }
            Unlock.None -> call { }
        }

    suspend fun encrypt(
        input: Input, output: FileRef?, recipients: List<String>, password: String?,
        signer: String?, signerUnlock: Unlock, armor: Boolean,
    ): String? = unlocked(signerUnlock, "signerPassphrase") { secret ->
        withOutput("encrypt", JsonElement.serializer(), output) {
            input("input", input)
            putJsonArray("recipients") { recipients.forEach { add(it) } }
            if (!password.isNullOrEmpty()) put("password", password)
            if (signer != null) { put("signer", signer); secret() }
            put("armor", armor)
        }.text
    }

    /** [discard]: decrypt without keeping the plaintext, to check that it can be decrypted. */
    suspend fun decrypt(
        input: Input, output: FileRef?, key: String?, unlock: Unlock, password: String?, discard: Boolean = false,
    ): OpOutput<DecryptResult?> =
        unlocked(unlock, "passphrase") { secret ->
            withOutput("decrypt", DecryptResult.serializer(), output) {
                input("input", input)
                if (discard) put("discard", true)
                if (key != null) { put("key", key); secret() }
                if (!password.isNullOrEmpty()) put("password", password)
            }
        }

    /** mode: detached, inline, cleartext */
    suspend fun sign(input: Input, output: FileRef?, signer: String, unlock: Unlock, mode: String, armor: Boolean): String? =
        unlocked(unlock, "passphrase") { secret ->
            withOutput("sign", JsonElement.serializer(), output) {
                input("input", input)
                put("signer", signer); put("mode", mode); put("armor", armor)
                secret()
            }.text
        }

    /** Reads the attached card and the stored keys it holds. */
    private fun JsonObjectBuilder.handle(h: CardHandle) {
        when (h) {
            is CardHandle.Usb -> put("fd", h.fd)
            is CardHandle.Channel -> put("channel", h.id)
        }
    }

    /** Runs a card method with the attached card; [build] adds the method's fields. */
    private suspend fun cardCall(method: String, build: JsonObjectBuilder.() -> Unit): CardKeyResult =
        cards.withCard { h ->
            call(method, CardKeyResult.serializer()) {
                putJsonObject("card") { handle(h) }
                build()
            }
        }

    /** Stops the card operation under way; it fails with "cancelled". */
    suspend fun cancelCard() {
        raw("card.cancel", JsonObject(emptyMap()))
    }

    suspend fun readCard(): CardRead = cards.withCard { h ->
        call("card.read", CardRead.serializer()) { putJsonObject("card") { handle(h) } }
    }

    /** which: "user" or "admin" */
    suspend fun changeCardPin(which: String, old: String, new: String) =
        cardCall("card.changePin") { put("which", which); put("old", old); put("new", new) }

    suspend fun unblockCardPin(admin: String?, resetCode: String?, new: String) = cardCall("card.unblockPin") {
        admin?.let { put("admin", it) }; resetCode?.let { put("resetCode", it) }; put("new", new)
    }

    /** With [admin] null, resets without the admin PIN by blocking it first. */
    suspend fun resetCard(admin: String?) = cardCall("card.reset") {
        if (admin != null) put("admin", admin) else put("forgot", true)
    }

    /** algorithm: curve25519, rsa2048, rsa3072, rsa4096 */
    suspend fun generateOnCard(
        admin: String, pin: String, name: String, email: String, algorithm: String, expiresIn: Long, overwrite: Boolean,
    ) = cardCall("card.generate") {
        put("admin", admin); put("pin", pin); put("name", name); put("email", email)
        put("algorithm", algorithm); put("expiresIn", expiresIn); put("overwrite", overwrite)
    }

    suspend fun moveKeyToCard(fpr: String, passphrase: String, admin: String, deleteLocal: Boolean, overwrite: Boolean) =
        cardCall("card.moveKey") {
            put("fingerprint", fpr); put("passphrase", passphrase); put("admin", admin)
            put("deleteLocal", deleteLocal); put("overwrite", overwrite)
        }

    suspend fun verifyDetached(data: Input, signature: Input): SigResult = call("verify", SigResult.serializer()) {
        input("signature", signature)
        input("input", data)
    }

    /** Verifies an inline or cleartext-signed message; the content goes to [output] or comes back as text. */
    suspend fun verifyInline(input: Input, output: FileRef?, discard: Boolean = false): OpOutput<SigResult?> =
        withOutput("verify", SigResult.serializer(), output) { input("input", input); put("discard", discard) }
}
