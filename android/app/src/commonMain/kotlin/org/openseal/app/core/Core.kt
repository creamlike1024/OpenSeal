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
}

@Serializable
data class ImportResult(val key: KeyInfo, val status: String)

@Serializable
data class Recipient(
    val keyId: String,
    val fingerprint: String? = null,
    val userId: String? = null,
    val hasSecret: Boolean = false,
    @SerialName("protected") val isProtected: Boolean = false,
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
}

/** The native core: method name and JSON in, JSON envelope out. */
fun interface CoreBridge {
    fun call(method: String, request: String): String
}

class SealException(val code: String, message: String) : Exception(message)

/** Result of an operation that may return text instead of writing a file. */
data class OpOutput<T>(val result: T, val text: String?)

class SealClient(private val bridge: CoreBridge, private val files: FileAccess) {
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

    suspend fun importKeys(input: Input): List<ImportResult> =
        call("keys.import", ListSerializer(ImportResult.serializer())) { input("input", input) }

    suspend fun exportKey(fpr: String, secret: Boolean): String =
        raw("keys.export", buildJsonObject { put("fingerprint", fpr); put("secret", secret) })
            .jsonObject["text"]!!.jsonPrimitive.content

    suspend fun deleteKey(fpr: String, secretOnly: Boolean) {
        raw("keys.delete", buildJsonObject { put("fingerprint", fpr); put("secretOnly", secretOnly) })
    }

    suspend fun checkPassphrase(fpr: String, passphrase: String) {
        raw("keys.checkPassphrase", buildJsonObject { put("fingerprint", fpr); put("passphrase", passphrase) })
    }

    suspend fun changePassphrase(fpr: String, old: String, new: String) {
        raw("keys.changePassphrase", buildJsonObject { put("fingerprint", fpr); put("old", old); put("new", new) })
    }

    suspend fun inspect(input: Input): Inspection = call("inspect", Inspection.serializer()) { input("input", input) }

    suspend fun encrypt(
        input: Input, output: FileRef?, recipients: List<String>, password: String?,
        signer: String?, signerPassphrase: String?, armor: Boolean,
    ): String? = withOutput("encrypt", JsonElement.serializer(), output) {
        input("input", input)
        putJsonArray("recipients") { recipients.forEach { add(it) } }
        if (!password.isNullOrEmpty()) put("password", password)
        if (signer != null) { put("signer", signer); put("signerPassphrase", signerPassphrase.orEmpty()) }
        put("armor", armor)
    }.text

    suspend fun decrypt(input: Input, output: FileRef?, key: String?, passphrase: String?, password: String?): OpOutput<DecryptResult?> =
        withOutput("decrypt", DecryptResult.serializer(), output) {
            input("input", input)
            if (key != null) { put("key", key); put("passphrase", passphrase.orEmpty()) }
            if (!password.isNullOrEmpty()) put("password", password)
        }

    /** mode: detached, inline, cleartext */
    suspend fun sign(input: Input, output: FileRef?, signer: String, passphrase: String?, mode: String, armor: Boolean): String? =
        withOutput("sign", JsonElement.serializer(), output) {
            input("input", input)
            put("signer", signer); put("passphrase", passphrase.orEmpty()); put("mode", mode); put("armor", armor)
        }.text

    suspend fun verifyDetached(data: Input, signature: Input): SigResult = call("verify", SigResult.serializer()) {
        input("signature", signature)
        input("input", data)
    }

    /** Verifies an inline or cleartext-signed message; the content goes to [output] or comes back as text. */
    suspend fun verifyInline(input: Input, output: FileRef?, discard: Boolean = false): OpOutput<SigResult?> =
        withOutput("verify", SigResult.serializer(), output) { input("input", input); put("discard", discard) }
}
