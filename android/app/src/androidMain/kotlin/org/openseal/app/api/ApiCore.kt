package org.openseal.app.api

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Base64
import org.openintents.openpgp.OpenPgpDecryptionResult
import org.openintents.openpgp.OpenPgpError
import org.openintents.openpgp.OpenPgpMetadata
import org.openintents.openpgp.OpenPgpSignatureResult
import org.openseal.app.core.FileRef
import org.openseal.app.core.Input
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SealClient
import org.openseal.app.core.SealException
import org.openseal.app.core.SigResult
import org.openseal.app.core.Unlock
import org.openseal.app.core.UnlockKind
import org.openseal.app.errorText
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.security.MessageDigest
import java.util.Date
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

/** Constants of the OpenPGP API (org.openintents.openpgp.util.OpenPgpApi). */
object Api {
    const val ACTION_CHECK_PERMISSION = "org.openintents.openpgp.action.CHECK_PERMISSION"
    const val ACTION_SIGN = "org.openintents.openpgp.action.SIGN"
    const val ACTION_CLEARTEXT_SIGN = "org.openintents.openpgp.action.CLEARTEXT_SIGN"
    const val ACTION_DETACHED_SIGN = "org.openintents.openpgp.action.DETACHED_SIGN"
    const val ACTION_ENCRYPT = "org.openintents.openpgp.action.ENCRYPT"
    const val ACTION_SIGN_AND_ENCRYPT = "org.openintents.openpgp.action.SIGN_AND_ENCRYPT"
    const val ACTION_QUERY_AUTOCRYPT_STATUS = "org.openintents.openpgp.action.QUERY_AUTOCRYPT_STATUS"
    const val ACTION_DECRYPT_VERIFY = "org.openintents.openpgp.action.DECRYPT_VERIFY"
    const val ACTION_DECRYPT_METADATA = "org.openintents.openpgp.action.DECRYPT_METADATA"
    const val ACTION_GET_SIGN_KEY_ID = "org.openintents.openpgp.action.GET_SIGN_KEY_ID"
    const val ACTION_GET_SIGN_KEY_ID_LEGACY = "org.openintents.openpgp.action.GET_SIGN_KEY_ID_LEGACY"
    const val ACTION_GET_KEY_IDS = "org.openintents.openpgp.action.GET_KEY_IDS"
    const val ACTION_GET_KEY = "org.openintents.openpgp.action.GET_KEY"
    const val ACTION_BACKUP = "org.openintents.openpgp.action.BACKUP"
    const val ACTION_UPDATE_AUTOCRYPT_PEER = "org.openintents.openpgp.action.UPDATE_AUTOCRYPT_PEER"

    const val EXTRA_API_VERSION = "api_version"
    const val EXTRA_REQUEST_ASCII_ARMOR = "ascii_armor"
    const val EXTRA_USER_IDS = "user_ids"
    const val EXTRA_KEY_IDS = "key_ids"
    const val EXTRA_KEY_IDS_SELECTED = "key_ids_selected"
    const val EXTRA_SIGN_KEY_ID = "sign_key_id"
    const val EXTRA_USER_ID = "user_id"
    const val EXTRA_PRESELECT_KEY_ID = "preselect_key_id"
    const val EXTRA_KEY_ID = "key_id"
    const val EXTRA_OPPORTUNISTIC_ENCRYPTION = "opportunistic"
    const val EXTRA_ORIGINAL_FILENAME = "original_filename"
    const val EXTRA_DETACHED_SIGNATURE = "detached_signature"
    const val EXTRA_SENDER_ADDRESS = "sender_address"

    const val RESULT_CODE = "result_code"
    const val RESULT_CODE_ERROR = 0
    const val RESULT_CODE_SUCCESS = 1
    const val RESULT_CODE_USER_INTERACTION_REQUIRED = 2
    const val RESULT_ERROR = "error"
    const val RESULT_INTENT = "intent"
    const val RESULT_SIGN_KEY_ID = "sign_key_id"
    const val RESULT_PRIMARY_USER_ID = "primary_user_id"
    const val RESULT_KEY_CREATION_TIME = "key_creation_time"
    const val RESULT_KEY_IDS = "key_ids"
    const val RESULT_DETACHED_SIGNATURE = "detached_signature"
    const val RESULT_SIGNATURE_MICALG = "signature_micalg"
    const val RESULT_SIGNATURE = "signature"
    const val RESULT_DECRYPTION = "decryption"
    const val RESULT_METADATA = "metadata"
    const val RESULT_CHARSET = "charset"
    const val RESULT_AUTOCRYPT_STATUS = "autocrypt_status"
    const val AUTOCRYPT_STATUS_UNAVAILABLE = 0
    const val AUTOCRYPT_STATUS_AVAILABLE = 2

    /** Oldest API version spoken; clients send theirs (11 today). */
    const val MIN_API_VERSION = 3
}

/** Why a call needs the user: what ApiActivity asks for. */
enum class Interaction { PERMISSION, PASSPHRASE, CARD, PICK_SIGN_KEY, PICK_RECIPIENTS }

/** The outcome of a crypto operation, before it becomes a result Intent. */
data class ApiResult(
    val signature: OpenPgpSignatureResult? = null,
    val decryption: OpenPgpDecryptionResult? = null,
    val metadata: OpenPgpMetadata? = null,
    val detached: ByteArray? = null,
    val micalg: String? = null,
)

/** A failure to report to the client as an OpenPgpError. */
class ApiError(val id: Int, message: String) : Exception(message)

/** A call that needs the user: answered with a PendingIntent to ApiActivity. */
class NeedsUser(val kind: Interaction, val fingerprint: String? = null, val requestHash: String? = null) : Exception()

fun keyIdHex(id: Long): String = String.format("%016X", id)
fun keyIdLong(hex: String): Long = java.lang.Long.parseUnsignedLong(hex.takeLast(16), 16)

/** The email of a user ID, "Name <a@b>" or a bare address. */
fun emailOf(userId: String): String =
    (Regex("<([^<>]+)>").find(userId)?.groupValues?.get(1) ?: userId).trim().lowercase()

/**
 * Runs OpenPGP API calls for OpenPgpService and ApiActivity. Inputs and
 * outputs go through files in app-private storage, removed after each
 * call, so a call can be inspected before it runs and handed over to
 * ApiActivity when it needs a smart card.
 */
class ApiCore(private val context: Context, private val client: SealClient) {
    private val dir = File(context.noBackupFilesDir, "api").apply { mkdirs() }

    private fun fileRef(f: File) = FileRef(Uri.fromFile(f).toString(), f.name)

    suspend fun keys(): List<KeyInfo> = client.listKeys()

    suspend fun exportPublic(fpr: String): String = client.exportKey(fpr, false)

    /** The key holding the primary or a subkey of that 64-bit key ID. */
    suspend fun keyById(id: Long): KeyInfo? {
        val hex = keyIdHex(id)
        return keys().firstOrNull { k -> k.keyId == hex || k.subkeys.any { it.keyId == hex } }
    }

    /** The usable encryption keys of a user ID's address, newest first. */
    suspend fun keysForUserId(userId: String): List<KeyInfo> {
        val email = emailOf(userId)
        return keys().filter { k -> k.usable && k.canEncrypt && k.userIds.any { it.email.equals(email, true) && !it.revoked } }
            .sortedByDescending { it.created }
    }

    // ---- Requests ----

    /** A parsed crypto request: what to do, with which keys, on which input. */
    inner class Op(val caller: String, val data: Intent, val input: File) {
        val action: String = data.action ?: ""
        val armor = data.getBooleanExtra(Api.EXTRA_REQUEST_ASCII_ARMOR, false)

        /** The key whose secret the operation uses, and how; null for none. */
        var secretKey: KeyInfo? = null
        var secretForSigning = true
        var recipients: List<String> = emptyList()
        var signer: KeyInfo? = null

        /** Identifies the same call made again after the user acted. */
        lateinit var hash: String
    }

    /** Parses a crypto call; throws NeedsUser or ApiError for what it lacks. */
    suspend fun prepare(caller: String, data: Intent, input: File): Op {
        val op = Op(caller, data, input)
        when (op.action) {
            Api.ACTION_SIGN, Api.ACTION_CLEARTEXT_SIGN, Api.ACTION_DETACHED_SIGN -> {
                op.signer = signKey(data)
                op.secretKey = op.signer
            }
            Api.ACTION_ENCRYPT, Api.ACTION_SIGN_AND_ENCRYPT -> {
                op.recipients = recipients(data)
                if (op.action == Api.ACTION_SIGN_AND_ENCRYPT) {
                    op.signer = signKey(data)
                    op.secretKey = op.signer
                }
            }
            Api.ACTION_DECRYPT_VERIFY, Api.ACTION_DECRYPT_METADATA -> {
                if (data.getByteArrayExtra(Api.EXTRA_DETACHED_SIGNATURE) == null) {
                    val ins = client.inspect(Input.File(fileRef(input)))
                    if (ins.kind == "encrypted") {
                        val all = keys()
                        val mine = ins.recipients.filter { it.hasSecret || it.onCard }
                            .mapNotNull { r -> all.firstOrNull { it.fingerprint == r.fingerprint } }
                            .sortedBy { it.unlockKind(false) == UnlockKind.CARD } // local secrets first
                        op.secretKey = mine.firstOrNull()
                            ?: throw ApiError(OpenPgpError.GENERIC_ERROR, "no secret key can decrypt this message")
                        op.secretForSigning = false
                    }
                }
            }
            else -> throw ApiError(OpenPgpError.GENERIC_ERROR, "unsupported action ${op.action}")
        }
        op.hash = hashOf(op)
        return op
    }

    private suspend fun signKey(data: Intent): KeyInfo {
        val id = data.getLongExtra(Api.EXTRA_SIGN_KEY_ID, 0L)
        if (id == 0L) throw NeedsUser(Interaction.PICK_SIGN_KEY)
        val k = keyById(id) ?: throw ApiError(OpenPgpError.GENERIC_ERROR, "signing key ${keyIdHex(id)} not found")
        if (!k.isOwn || !k.canSign || !k.usable) throw ApiError(OpenPgpError.GENERIC_ERROR, "key ${keyIdHex(id)} cannot sign")
        return k
    }

    private suspend fun recipients(data: Intent): List<String> {
        val out = linkedSetOf<String>()
        data.getLongArrayExtra(Api.EXTRA_KEY_IDS)?.forEach { id ->
            out += (keyById(id) ?: throw ApiError(OpenPgpError.GENERIC_ERROR, "key ${keyIdHex(id)} not found")).fingerprint
        }
        val selected = data.getLongArrayExtra(Api.EXTRA_KEY_IDS_SELECTED)
        if (selected != null) {
            selected.forEach { id -> keyById(id)?.let { out += it.fingerprint } }
        } else {
            val missing = mutableListOf<String>()
            data.getStringArrayExtra(Api.EXTRA_USER_IDS)?.forEach { uid ->
                val k = keysForUserId(uid).firstOrNull()
                if (k == null) missing += uid else out += k.fingerprint
            }
            if (missing.isNotEmpty()) {
                if (data.getBooleanExtra(Api.EXTRA_OPPORTUNISTIC_ENCRYPTION, false)) {
                    throw ApiError(OpenPgpError.OPPORTUNISTIC_MISSING_KEYS, "no keys for ${missing.joinToString()}")
                }
                throw NeedsUser(Interaction.PICK_RECIPIENTS)
            }
        }
        if (out.isEmpty()) throw ApiError(OpenPgpError.NO_USER_IDS, "no recipients")
        return out.toList()
    }

    private fun hashOf(op: Op): String {
        val md = MessageDigest.getInstance("SHA-256")
        fun add(s: String?) { md.update((s ?: "").toByteArray()); md.update(0) }
        add(op.caller); add(op.action); add(op.armor.toString())
        add(op.secretKey?.fingerprint); add(op.signer?.fingerprint); op.recipients.forEach(::add)
        add(op.data.getStringExtra(Api.EXTRA_ORIGINAL_FILENAME))
        op.data.getByteArrayExtra(Api.EXTRA_DETACHED_SIGNATURE)?.let { md.update(it) }
        FileInputStream(op.input).use { s ->
            val buf = ByteArray(64 * 1024)
            while (true) { val n = s.read(buf); if (n < 0) break; md.update(buf, 0, n) }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }

    /** What the secret of an operation needs before it can run. */
    fun unlockKind(op: Op): UnlockKind {
        val k = op.secretKey ?: return UnlockKind.NONE
        return k.unlockKind(op.secretForSigning)
    }

    /** Runs a prepared operation, writing its output to [out]. */
    suspend fun run(op: Op, unlock: Unlock, out: File, senderAddress: String?): ApiResult {
        val input = Input.File(fileRef(op.input))
        val output = fileRef(out)
        return when (op.action) {
            Api.ACTION_SIGN, Api.ACTION_CLEARTEXT_SIGN -> {
                client.sign(input, output, op.signer!!.fingerprint, unlock, "cleartext", true)
                ApiResult()
            }
            Api.ACTION_DETACHED_SIGN -> {
                client.sign(input, output, op.signer!!.fingerprint, unlock, "detached", op.armor)
                val sig = out.readBytes()
                out.writeBytes(ByteArray(0))
                ApiResult(detached = sig, micalg = micalg(sig))
            }
            Api.ACTION_ENCRYPT, Api.ACTION_SIGN_AND_ENCRYPT -> {
                client.encrypt(input, output, op.recipients, null, op.signer?.fingerprint, unlock, op.armor)
                ApiResult()
            }
            else -> decryptVerify(op, input, output, unlock, out, senderAddress)
        }
    }

    private suspend fun decryptVerify(
        op: Op, input: Input, output: FileRef, unlock: Unlock, out: File, sender: String?,
    ): ApiResult {
        val detached = op.data.getByteArrayExtra(Api.EXTRA_DETACHED_SIGNATURE)
        if (detached != null) {
            val sigFile = File(dir, "sig-" + UUID.randomUUID()).apply { writeBytes(detached) }
            try {
                val r = client.verifyDetached(input, Input.File(fileRef(sigFile)))
                return ApiResult(signature(r, sender), OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED))
            } finally {
                sigFile.delete()
            }
        }
        val key = op.secretKey
        if (key != null) {
            val r = client.decrypt(input, output, key.fingerprint, unlock, null)
            val name = r.result?.filename.orEmpty()
            return ApiResult(
                signature(r.result?.signature, sender),
                OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_ENCRYPTED),
                OpenPgpMetadata(name, "application/octet-stream", 0, out.length()),
            )
        }
        val kind = client.inspect(input).kind
        if (kind == "signed" || kind == "cleartext") {
            val r = client.verifyInline(input, output)
            return ApiResult(
                signature(r.result, sender),
                OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED),
                OpenPgpMetadata("", "text/plain", 0, out.length()),
            )
        }
        // Not OpenPGP: the data as it is.
        op.input.copyTo(out, overwrite = true)
        return ApiResult(
            OpenPgpSignatureResult.createWithNoSignature(),
            OpenPgpDecryptionResult(OpenPgpDecryptionResult.RESULT_NOT_ENCRYPTED),
        )
    }

    private suspend fun signature(r: SigResult?, sender: String?): OpenPgpSignatureResult {
        if (r == null || r.status == "not_signed") return OpenPgpSignatureResult.createWithNoSignature()
        val time = if (r.created > 0) Date(r.created * 1000) else null
        val keyId = r.signerKeyId?.let(::keyIdLong) ?: 0L
        return when (r.status) {
            "unknown_key" -> OpenPgpSignatureResult.createWithKeyMissing(keyId, time)
            "valid" -> {
                val k = r.fingerprint?.let { f -> keys().firstOrNull { it.fingerprint == f } }
                    ?: return OpenPgpSignatureResult.createWithKeyMissing(keyId, time)
                val status = when {
                    k.revoked -> OpenPgpSignatureResult.RESULT_INVALID_KEY_REVOKED
                    k.expired -> OpenPgpSignatureResult.RESULT_INVALID_KEY_EXPIRED
                    k.isOwn -> OpenPgpSignatureResult.RESULT_VALID_KEY_CONFIRMED
                    else -> OpenPgpSignatureResult.RESULT_VALID_KEY_UNCONFIRMED
                }
                withSigner(status, k, sender, time)
            }
            else -> {
                // A key problem names the signer, as the API's statuses for it do; a signature that
                // does not match its content is only reported invalid: the content may be forged.
                val m = r.message.orEmpty()
                val status = when {
                    "revoked" in m -> OpenPgpSignatureResult.RESULT_INVALID_KEY_REVOKED
                    "key expired" in m -> OpenPgpSignatureResult.RESULT_INVALID_KEY_EXPIRED
                    "weak algorithms" in m -> OpenPgpSignatureResult.RESULT_INVALID_KEY_INSECURE
                    else -> null
                }
                val k = r.fingerprint?.let { f -> keys().firstOrNull { it.fingerprint == f } }
                if (status != null && k != null) withSigner(status, k, sender, time)
                else OpenPgpSignatureResult.createWithInvalidSignature()
            }
        }
    }

    private fun withSigner(status: Int, k: KeyInfo, sender: String?, time: Date?): OpenPgpSignatureResult {
        val uids = k.userIds.filter { !it.revoked }.map { it.raw }
        val senderStatus = when {
            sender.isNullOrBlank() -> OpenPgpSignatureResult.SenderStatusResult.UNKNOWN
            k.userIds.any { !it.revoked && it.email.equals(emailOf(sender), true) } ->
                if (k.isOwn) OpenPgpSignatureResult.SenderStatusResult.USER_ID_CONFIRMED
                else OpenPgpSignatureResult.SenderStatusResult.USER_ID_UNCONFIRMED
            else -> OpenPgpSignatureResult.SenderStatusResult.USER_ID_MISSING
        }
        return OpenPgpSignatureResult.createWithValidSignature(
            status, k.userIds.firstOrNull()?.raw, keyIdLong(k.keyId), uids,
            if (k.isOwn) uids else emptyList(), senderStatus, time,
        )
    }

    // ---- Files ----

    /** Copies a client's input pipe to a file. */
    fun spool(input: ParcelFileDescriptor?): File {
        val f = File(dir, "in-" + UUID.randomUUID())
        FileOutputStream(f).use { o ->
            input?.let { ParcelFileDescriptor.AutoCloseInputStream(it).use { i -> i.copyTo(o) } }
        }
        return f
    }

    fun newOutput(): File = File(dir, "out-" + UUID.randomUUID())

    /** The spooled input of a call handed to ApiActivity. */
    fun requestFile(hash: String): File = File(dir, "req-$hash")

    /** Removes files of calls given up on. */
    fun sweep() {
        val old = System.currentTimeMillis() - 30 * 60_000
        dir.listFiles()?.filter { it.lastModified() < old }?.forEach { it.delete() }
    }

    // ---- Results ----

    fun success(r: ApiResult = ApiResult()): Intent = Intent().apply {
        putExtra(Api.RESULT_CODE, Api.RESULT_CODE_SUCCESS)
        r.signature?.let { putExtra(Api.RESULT_SIGNATURE, it) }
        r.decryption?.let { putExtra(Api.RESULT_DECRYPTION, it) }
        r.metadata?.let { putExtra(Api.RESULT_METADATA, it) }
        r.detached?.let { putExtra(Api.RESULT_DETACHED_SIGNATURE, it) }
        r.micalg?.let { putExtra(Api.RESULT_SIGNATURE_MICALG, it) }
    }

    fun error(id: Int, message: String): Intent = Intent().apply {
        putExtra(Api.RESULT_CODE, Api.RESULT_CODE_ERROR)
        putExtra(Api.RESULT_ERROR, OpenPgpError(id, message))
    }

    fun error(e: Throwable): Intent = when (e) {
        is ApiError -> error(e.id, e.message.orEmpty())
        is SealException -> error(
            if (e.code == "bad_passphrase" || e.code == "wrong_pin") OpenPgpError.NO_OR_WRONG_PASSPHRASE else OpenPgpError.GENERIC_ERROR,
            errorText(e),
        )
        else -> error(OpenPgpError.GENERIC_ERROR, e.message ?: e.toString())
    }

    /** A result asking the client to show ApiActivity, then call again with its result. */
    fun interaction(caller: String, data: Intent, need: NeedsUser): Intent {
        val i = Intent(context, ApiActivity::class.java)
            .putExtra(ApiActivity.EXTRA_KIND, need.kind.name)
            .putExtra(ApiActivity.EXTRA_CALLER, caller)
            .putExtra(ApiActivity.EXTRA_DATA, Intent(data))
            .putExtra(ApiActivity.EXTRA_FINGERPRINT, need.fingerprint)
            .putExtra(ApiActivity.EXTRA_HASH, need.requestHash)
        var flags = PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= 23) flags = flags or PendingIntent.FLAG_IMMUTABLE
        val pi = PendingIntent.getActivity(context, requestCodes.incrementAndGet(), i, flags)
        return Intent().putExtra(Api.RESULT_CODE, Api.RESULT_CODE_USER_INTERACTION_REQUIRED).putExtra(Api.RESULT_INTENT, pi)
    }

    companion object {
        private val requestCodes = AtomicInteger((System.currentTimeMillis() and 0xFFFF).toInt())

        /** The micalg of a detached signature (RFC 3156): its hash algorithm. */
        fun micalg(sig: ByteArray): String? {
            var b = sig
            val text = String(sig, Charsets.US_ASCII)
            if (text.startsWith("-----BEGIN")) {
                val body = text.lines().dropWhile { it.isNotBlank() }.drop(1)
                    .takeWhile { !it.startsWith("=") && !it.startsWith("-----") }.joinToString("")
                b = runCatching { Base64.decode(body, Base64.DEFAULT) }.getOrNull() ?: return null
            }
            if (b.isEmpty() || b[0].toInt() and 0x80 == 0) return null
            val h = b[0].toInt() and 0xFF
            val off = if (h and 0x40 != 0) {
                when (b.getOrNull(1)?.toInt()?.and(0xFF) ?: return null) {
                    in 0..191 -> 2
                    in 192..223 -> 3
                    255 -> 6
                    else -> return null
                }
            } else {
                1 + when (h and 3) { 0 -> 1; 1 -> 2; 2 -> 4; else -> return null }
            }
            val version = b.getOrNull(off)?.toInt() ?: return null
            val algo = (if (version == 3) b.getOrNull(off + 16) else b.getOrNull(off + 3))?.toInt()?.and(0xFF) ?: return null
            return when (algo) {
                2 -> "pgp-sha1"; 8 -> "pgp-sha256"; 9 -> "pgp-sha384"; 10 -> "pgp-sha512"; 11 -> "pgp-sha224"
                else -> null
            }
        }
    }
}
