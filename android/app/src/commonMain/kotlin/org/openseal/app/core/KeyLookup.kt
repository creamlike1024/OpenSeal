package org.openseal.app.core

import org.openseal.app.res.*
import org.openseal.app.str
import org.openseal.app.Platform

/** Where a key was found. */
enum class KeySource {
    WKD, KEYS_OPENPGP_ORG;

    val label: String get() = if (this == WKD) str(Res.string.lookup_source_wkd) else "keys.openpgp.org"
}

/** Keys downloaded from one source, as importing them would change the store. */
data class LookupHit(val source: KeySource, val data: ByteArray, val keys: List<ImportResult>)

/** The outcome of asking one source. */
data class LookupAttempt(val source: KeySource, val hit: LookupHit?, val error: String?)

/**
 * Finds public keys online: by email through the Web Key Directory of the
 * address's domain and keys.openpgp.org, by fingerprint or key ID through
 * keys.openpgp.org. Nothing is imported: the caller shows the results.
 */
class KeyLookup(private val platform: Platform, private val client: SealClient) {
    sealed interface Query {
        data class Email(val address: String) : Query
        /** [emails] are also looked up in their Web Key Directories (updating a known key). */
        data class Fingerprint(val hex: String, val emails: List<String> = emptyList()) : Query
        data class KeyId(val hex: String) : Query
    }

    companion object {
        private const val VKS = "https://keys.openpgp.org/vks/v1"

        /** Reads what the user typed: an address, a fingerprint or a key ID. */
        fun parse(text: String): Query? {
            val t = text.trim()
            if (Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(t)) return Query.Email(t)
            val hex = t.removePrefix("0x").removePrefix("0X").replace(" ", "").uppercase()
            if (!Regex("^[0-9A-F]+$").matches(hex)) return null
            return when (hex.length) {
                40, 64 -> Query.Fingerprint(hex)
                16 -> Query.KeyId(hex)
                else -> null
            }
        }

        private const val ZBASE32 = "ybndrfg8ejkmcpqxot1uwisza345h769"

        fun zbase32(b: ByteArray): String {
            val sb = StringBuilder()
            var buf = 0
            var bits = 0
            for (x in b) {
                buf = (buf shl 8) or (x.toInt() and 0xFF)
                bits += 8
                while (bits >= 5) {
                    sb.append(ZBASE32[(buf shr (bits - 5)) and 31])
                    bits -= 5
                }
            }
            if (bits > 0) sb.append(ZBASE32[(buf shl (5 - bits)) and 31])
            return sb.toString()
        }

        private fun urlEncode(s: String): String = buildString {
            for (b in s.encodeToByteArray()) {
                val c = b.toInt().toChar()
                if (c.isLetterOrDigit() && c.code < 128 || c in "-._~") append(c)
                else append('%').append(((b.toInt() and 0xFF) + 0x100).toString(16).substring(1).uppercase())
            }
        }
    }

    /** The Web Key Directory URLs of an address: the advanced method, then the direct one. */
    fun wkdUrls(address: String): List<String> {
        val local = address.substringBeforeLast('@')
        val domain = address.substringAfterLast('@').lowercase()
        val hash = zbase32(platform.sha1(local.lowercase().encodeToByteArray()))
        val l = urlEncode(local)
        return listOf(
            "https://openpgpkey.$domain/.well-known/openpgpkey/$domain/hu/$hash?l=$l",
            "https://$domain/.well-known/openpgpkey/hu/$hash?l=$l",
        )
    }

    suspend fun lookup(q: Query): List<LookupAttempt> = when (q) {
        is Query.Email -> listOf(
            fetch(KeySource.WKD, wkdUrls(q.address)) { keys ->
                // A directory may serve other keys of the domain: keep the address's.
                keys.filter { r -> r.key.userIds.any { it.email.equals(q.address, true) } }
            },
            fetch(KeySource.KEYS_OPENPGP_ORG, listOf("$VKS/by-email/${urlEncode(q.address)}")) { it },
        )
        is Query.Fingerprint -> {
            val same = { keys: List<ImportResult> ->
                keys.filter { it.key.fingerprint == q.hex || it.key.subkeys.any { s -> s.fingerprint == q.hex } }
            }
            val wkd = q.emails.firstNotNullOfOrNull { e -> fetch(KeySource.WKD, wkdUrls(e), same).takeIf { it.hit != null } }
                ?: q.emails.firstOrNull()?.let { fetch(KeySource.WKD, wkdUrls(it), same) }
            listOfNotNull(wkd, fetch(KeySource.KEYS_OPENPGP_ORG, listOf("$VKS/by-fingerprint/${q.hex}"), same))
        }
        is Query.KeyId -> listOf(fetch(KeySource.KEYS_OPENPGP_ORG, listOf("$VKS/by-keyid/${q.hex}")) { it })
    }

    private suspend fun fetch(
        source: KeySource, urls: List<String>, keep: (List<ImportResult>) -> List<ImportResult>,
    ): LookupAttempt {
        var error: String? = null
        for (url in urls) {
            val r = platform.httpGet(url)
            when {
                r == null -> { error = str(Res.string.lookup_unreachable); continue }
                r.status == 404 -> { error = null; continue }
                r.status !in 200..299 -> { error = str(Res.string.lookup_server_status, r.status); continue }
            }
            val keys = runCatching { client.previewKeys(Input.Data(r!!.body)) }.getOrElse {
                error = str(Res.string.lookup_not_a_key)
                continue
            }
            val mine = keep(keys)
            if (mine.isEmpty()) { error = null; continue }
            return LookupAttempt(source, LookupHit(source, r!!.body, mine), null)
        }
        return LookupAttempt(source, null, error)
    }
}
