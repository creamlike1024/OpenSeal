package org.openseal.app.api

import android.app.Service
import android.content.Intent
import android.os.Binder
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.util.Log
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.openintents.openpgp.IOpenPgpService
import org.openintents.openpgp.IOpenPgpService2
import org.openintents.openpgp.OpenPgpError
import org.openseal.app.AndroidFiles
import org.openseal.app.core.CardAccess
import org.openseal.app.core.CardHandle
import org.openseal.app.core.SealClient
import org.openseal.app.core.SealException
import org.openseal.app.core.Unlock
import org.openseal.app.core.UnlockKind
import org.openseal.app.goBridge
import java.io.File
import java.io.FileInputStream
import java.util.concurrent.ConcurrentHashMap

/**
 * The OpenPGP API (org.openintents.openpgp) for other apps: mail clients
 * and password managers encrypt, decrypt and sign through it.
 */
class OpenPgpService : Service() {
    private lateinit var core: ApiCore
    private lateinit var perms: ApiPermissions

    /** Write ends of the output pipes clients asked for, by pipe ID. */
    private val pipes = ConcurrentHashMap<Int, ParcelFileDescriptor>()

    override fun onCreate() {
        super.onCreate()
        // The service runs no card: those calls go to ApiActivity.
        val noCards = object : CardAccess {
            override suspend fun <T> withCard(block: suspend (CardHandle) -> T): T =
                throw SealException("no_card", "smart cards are used from the confirmation screen")
        }
        core = ApiCore(this, SealClient(goBridge, AndroidFiles(this), noCards))
        perms = ApiPermissions(this)
        core.sweep()
    }

    private val v2 = object : IOpenPgpService2.Stub() {
        override fun createOutputPipe(pipeId: Int): ParcelFileDescriptor {
            val (read, write) = ParcelFileDescriptor.createPipe()
            pipes.put(pipeId, write)?.close()
            return read
        }

        override fun execute(data: Intent, input: ParcelFileDescriptor?, pipeId: Int): Intent =
            handle(data, input, pipes.remove(pipeId))
    }

    @Suppress("DEPRECATION")
    private val v1 = object : IOpenPgpService.Stub() {
        override fun execute(data: Intent, input: ParcelFileDescriptor?, output: ParcelFileDescriptor?): Intent =
            handle(data, input, output)
    }

    override fun onBind(intent: Intent): IBinder =
        if (intent.action == "org.openintents.openpgp.IOpenPgpService") v1 else v2

    private fun callerPackage(): String? {
        val pkgs = packageManager.getPackagesForUid(Binder.getCallingUid()) ?: return null
        return pkgs.singleOrNull() ?: pkgs.sorted().firstOrNull()
    }

    private fun handle(data: Intent, input: ParcelFileDescriptor?, output: ParcelFileDescriptor?): Intent {
        val caller = callerPackage()
        val ident = Binder.clearCallingIdentity()
        try {
            if (caller == null) return core.error(OpenPgpError.GENERIC_ERROR, "unknown caller")
            data.setExtrasClassLoader(javaClass.classLoader)
            return runBlocking(Dispatchers.IO) { execute(caller, data, input, output) }
        } catch (e: Exception) {
            Log.w(TAG, "execute", e)
            return core.error(e)
        } finally {
            Binder.restoreCallingIdentity(ident)
            runCatching { input?.close() }
            runCatching { output?.close() }
        }
    }

    private suspend fun execute(caller: String, data: Intent, input: ParcelFileDescriptor?, output: ParcelFileDescriptor?): Intent {
        val version = data.getIntExtra(Api.EXTRA_API_VERSION, -1)
        if (version < Api.MIN_API_VERSION) {
            return core.error(OpenPgpError.INCOMPATIBLE_API_VERSIONS, "API version $version not supported")
        }
        if (!perms.isAllowed(caller)) return core.interaction(caller, data, NeedsUser(Interaction.PERMISSION))
        return try {
            when (data.action) {
                Api.ACTION_CHECK_PERMISSION, Api.ACTION_UPDATE_AUTOCRYPT_PEER -> core.success()
                Api.ACTION_GET_SIGN_KEY_ID, Api.ACTION_GET_SIGN_KEY_ID_LEGACY -> getSignKeyId(data)
                Api.ACTION_GET_KEY_IDS -> getKeyIds(data)
                Api.ACTION_GET_KEY -> getKey(data, output)
                Api.ACTION_QUERY_AUTOCRYPT_STATUS -> autocryptStatus(data)
                Api.ACTION_BACKUP -> core.error(OpenPgpError.GENERIC_ERROR, "backups are made in the OpenSeal app")
                else -> crypto(caller, data, input, output)
            }
        } catch (e: NeedsUser) {
            core.interaction(caller, data, e)
        }
    }

    private suspend fun getSignKeyId(data: Intent): Intent {
        val id = data.getLongExtra(Api.EXTRA_SIGN_KEY_ID, 0L)
        val k = if (id != 0L) core.keyById(id) else null
        if (k == null || !k.isOwn) throw NeedsUser(Interaction.PICK_SIGN_KEY)
        return core.success()
            .putExtra(Api.RESULT_SIGN_KEY_ID, keyIdLong(k.keyId))
            .putExtra(Api.RESULT_PRIMARY_USER_ID, k.userIds.firstOrNull()?.raw)
            .putExtra(Api.RESULT_KEY_CREATION_TIME, k.created)
    }

    private suspend fun getKeyIds(data: Intent): Intent {
        data.getLongArrayExtra(Api.EXTRA_KEY_IDS_SELECTED)?.let {
            return core.success().putExtra(Api.RESULT_KEY_IDS, it)
        }
        val ids = mutableListOf<Long>()
        data.getLongArrayExtra(Api.EXTRA_KEY_IDS)?.let { ids += it.toList() }
        for (uid in data.getStringArrayExtra(Api.EXTRA_USER_IDS).orEmpty()) {
            val k = core.keysForUserId(uid).firstOrNull() ?: throw NeedsUser(Interaction.PICK_RECIPIENTS)
            ids += keyIdLong(k.keyId)
        }
        if (ids.isEmpty()) throw NeedsUser(Interaction.PICK_RECIPIENTS)
        return core.success().putExtra(Api.RESULT_KEY_IDS, ids.distinct().toLongArray())
    }

    private suspend fun getKey(data: Intent, output: ParcelFileDescriptor?): Intent {
        val k = core.keyById(data.getLongExtra(Api.EXTRA_KEY_ID, 0L))
            ?: return core.error(OpenPgpError.GENERIC_ERROR, "key not found")
        if (output != null) {
            val armored = core.exportPublic(k.fingerprint)
            ParcelFileDescriptor.AutoCloseOutputStream(output).use { o ->
                if (data.getBooleanExtra(Api.EXTRA_REQUEST_ASCII_ARMOR, false)) o.write(armored.toByteArray())
                else o.write(dearmor(armored))
            }
        }
        return core.success().putExtra(Api.RESULT_KEY_IDS, longArrayOf(keyIdLong(k.keyId)))
    }

    private suspend fun autocryptStatus(data: Intent): Intent {
        val uids = data.getStringArrayExtra(Api.EXTRA_USER_IDS).orEmpty()
        val ok = uids.isNotEmpty() && uids.all { core.keysForUserId(it).isNotEmpty() }
        return core.success().putExtra(
            Api.RESULT_AUTOCRYPT_STATUS,
            if (ok) Api.AUTOCRYPT_STATUS_AVAILABLE else Api.AUTOCRYPT_STATUS_UNAVAILABLE,
        )
    }

    private suspend fun crypto(caller: String, data: Intent, input: ParcelFileDescriptor?, output: ParcelFileDescriptor?): Intent {
        val inFile = core.spool(input)
        var keepInput = false
        val outFile = core.newOutput()
        try {
            val op = core.prepare(caller, data, inFile)
            // Done by ApiActivity with a smart card, for this very call.
            ApiState.takeDone(op.hash)?.let { d ->
                try {
                    deliver(d.output, output)
                } finally {
                    d.output.delete()
                }
                return core.success(d.result)
            }
            val unlock = when (core.unlockKind(op)) {
                UnlockKind.NONE -> Unlock.None
                UnlockKind.PASSPHRASE -> {
                    val k = op.secretKey!!
                    Unlock.Passphrase(
                        ApiState.passphrase(k.fingerprint) ?: throw NeedsUser(Interaction.PASSPHRASE, k.fingerprint),
                    )
                }
                UnlockKind.CARD -> {
                    // ApiActivity runs it on the card, from this copy of the input.
                    inFile.renameTo(core.requestFile(op.hash))
                    keepInput = true
                    throw NeedsUser(Interaction.CARD, op.secretKey!!.fingerprint, op.hash)
                }
            }
            val result = try {
                core.run(op, unlock, outFile, data.getStringExtra(Api.EXTRA_SENDER_ADDRESS))
            } catch (e: SealException) {
                if (e.code == "bad_passphrase") {
                    // The passphrase changed since it was cached.
                    op.secretKey?.let { ApiState.forgetPassphrase(it.fingerprint) }
                    throw NeedsUser(Interaction.PASSPHRASE, op.secretKey?.fingerprint)
                }
                throw e
            }
            deliver(outFile, output)
            return core.success(result)
        } finally {
            if (!keepInput) inFile.delete()
            outFile.delete()
        }
    }

    private fun deliver(file: File, output: ParcelFileDescriptor?) {
        if (output == null) return
        ParcelFileDescriptor.AutoCloseOutputStream(output).use { o ->
            if (file.exists()) FileInputStream(file).use { it.copyTo(o) }
        }
    }

    companion object {
        private const val TAG = "OpenSealApi"

        /** The binary packets of an armored block. */
        fun dearmor(armored: String): ByteArray {
            val body = armored.lines().dropWhile { !it.startsWith("-----BEGIN") }.drop(1)
                .dropWhile { it.isNotBlank() }.drop(1)
                .takeWhile { !it.startsWith("=") && !it.startsWith("-----") }.joinToString("")
            return android.util.Base64.decode(body, android.util.Base64.DEFAULT)
        }
    }
}

