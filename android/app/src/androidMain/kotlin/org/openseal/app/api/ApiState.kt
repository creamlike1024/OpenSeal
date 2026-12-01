package org.openseal.app.api

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import java.io.File
import java.security.MessageDigest
import java.util.concurrent.ConcurrentHashMap

/** In-memory state shared by OpenPgpService and ApiActivity, in one process. */
object ApiState {
    /** How long an unlocked passphrase and a finished card operation are kept. */
    const val PASSPHRASE_TTL = 10 * 60_000L
    private const val DONE_TTL = 5 * 60_000L

    private class Timed<T>(val value: T, val until: Long)

    private val passphrases = ConcurrentHashMap<String, Timed<String>>()

    fun passphrase(fingerprint: String): String? {
        val t = passphrases[fingerprint] ?: return null
        if (System.currentTimeMillis() > t.until) {
            passphrases.remove(fingerprint)
            return null
        }
        return t.value
    }

    fun putPassphrase(fingerprint: String, passphrase: String) {
        passphrases[fingerprint] = Timed(passphrase, System.currentTimeMillis() + PASSPHRASE_TTL)
    }

    fun forgetPassphrase(fingerprint: String) {
        passphrases.remove(fingerprint)
    }

    fun forgetAll() = passphrases.clear()

    /** A card operation ApiActivity ran for a call the client makes again. */
    class Done(val result: ApiResult, val output: File)

    private val done = ConcurrentHashMap<String, Timed<Done>>()

    fun putDone(hash: String, d: Done) {
        done[hash] = Timed(d, System.currentTimeMillis() + DONE_TTL)
    }

    /** Takes the finished operation of a call, once. */
    fun takeDone(hash: String): Done? {
        val t = done.remove(hash) ?: return null
        if (System.currentTimeMillis() > t.until) {
            t.value.output.delete()
            return null
        }
        return t.value
    }
}

/** Apps the user allowed to use OpenSeal, by package and signing certificate. */
class ApiPermissions(private val context: Context) {
    private val prefs = context.getSharedPreferences("api_allowed", Context.MODE_PRIVATE)
    // Labels are kept from when the app was allowed: package visibility
    // hides other apps from OpenSeal unless they are calling it.
    private val labels = context.getSharedPreferences("api_labels", Context.MODE_PRIVATE)

    /** The SHA-256 of a package's signing certificates, or null if unknown. */
    fun certOf(pkg: String): String? = runCatching {
        val pm = context.packageManager
        val sigs = if (Build.VERSION.SDK_INT >= 28) {
            val info = pm.getPackageInfo(pkg, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo ?: return null
            if (info.hasMultipleSigners()) info.apkContentsSigners else info.signingCertificateHistory
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(pkg, PackageManager.GET_SIGNATURES).signatures
        } ?: return null
        val md = MessageDigest.getInstance("SHA-256")
        sigs.map { s -> md.digest(s.toByteArray()).joinToString("") { "%02x".format(it) } }.sorted().joinToString(",")
    }.getOrNull()

    fun isAllowed(pkg: String): Boolean {
        val want = prefs.getString(pkg, null)?.split(",") ?: return false
        val cert = certOf(pkg)?.split(",") ?: return false
        // With a rotated signing key, the history still holds the old certificate.
        return cert.any { it in want }
    }

    fun allow(pkg: String) {
        val cert = certOf(pkg) ?: return
        prefs.edit().putString(pkg, cert).apply()
        labels.edit().putString(pkg, label(pkg)).apply()
    }

    fun revoke(pkg: String) {
        prefs.edit().remove(pkg).apply()
        labels.edit().remove(pkg).apply()
    }

    fun allowed(): List<String> = prefs.all.keys.sorted()

    fun label(pkg: String): String = runCatching {
        val pm = context.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(pkg, 0)).toString()
    }.getOrNull() ?: labels.getString(pkg, null) ?: pkg
}
