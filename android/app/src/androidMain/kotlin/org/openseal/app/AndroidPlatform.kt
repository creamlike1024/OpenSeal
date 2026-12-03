package org.openseal.app

import org.openseal.app.res.*
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PersistableBundle
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.text.format.Formatter
import androidx.activity.ComponentActivity
import androidx.activity.result.contract.ActivityResultContract
import androidx.activity.result.contract.ActivityResultContracts
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.openseal.app.core.FileAccess
import org.openseal.app.core.FileRef
import java.text.DateFormat
import java.util.Date

/** Storage Access Framework documents as file descriptors for the core. */
class AndroidFiles(private val context: Context) : FileAccess {
    override fun openRead(ref: FileRef): Int =
        context.contentResolver.openFileDescriptor(Uri.parse(ref.uri), "r")?.detachFd()
            ?: error(str(Res.string.error_cannot_open, ref.name))

    override fun openWrite(ref: FileRef): Int {
        val uri = Uri.parse(ref.uri)
        val pfd = runCatching { context.contentResolver.openFileDescriptor(uri, "wt") }.getOrNull()
            ?: context.contentResolver.openFileDescriptor(uri, "w")
        return pfd?.detachFd() ?: error(str(Res.string.error_cannot_write, ref.name))
    }

    override fun delete(ref: FileRef): Boolean =
        runCatching { DocumentsContract.deleteDocument(context.contentResolver, Uri.parse(ref.uri)) }.getOrDefault(false)

    fun describe(uri: Uri): FileRef {
        var name: String? = null
        var size: Long? = null
        runCatching {
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE), null, null, null)?.use { c ->
                if (c.moveToFirst()) {
                    name = c.getString(0)
                    if (!c.isNull(1)) size = c.getLong(1)
                }
            }
        }
        return FileRef(uri.toString(), name ?: uri.lastPathSegment ?: "file", size)
    }
}

/** CreateDocument with a name chosen at launch time. */
private class CreateAnyDocument : ActivityResultContract<String, Uri?>() {
    override fun createIntent(context: Context, input: String) =
        Intent(Intent.ACTION_CREATE_DOCUMENT).addCategory(Intent.CATEGORY_OPENABLE)
            .setType("application/octet-stream")
            .putExtra(Intent.EXTRA_TITLE, input)

    override fun parseResult(resultCode: Int, intent: Intent?): Uri? = intent?.data
}

/** Must be created in Activity.onCreate, before the activity is started. */
class AndroidPlatform(private val activity: ComponentActivity, val files: AndroidFiles) : Platform {
    private var pending: CompletableDeferred<Uri?>? = null

    private val openLauncher = activity.registerForActivityResult(ActivityResultContracts.OpenDocument()) { complete(it) }
    private val createLauncher = activity.registerForActivityResult(CreateAnyDocument()) { complete(it) }

    private fun complete(uri: Uri?) {
        pending?.complete(uri)
        pending = null
    }

    private suspend fun await(launch: () -> Unit): Uri? {
        pending?.complete(null)
        val d = CompletableDeferred<Uri?>()
        pending = d
        launch()
        return d.await()
    }

    override suspend fun pickFile(): FileRef? =
        await { openLauncher.launch(arrayOf("*/*")) }?.let { withContext(Dispatchers.IO) { files.describe(it) } }

    override suspend fun createFile(suggestedName: String): FileRef? =
        await { createLauncher.launch(suggestedName) }?.let { withContext(Dispatchers.IO) { files.describe(it) } }

    override suspend fun writeText(ref: FileRef, text: String) = withContext(Dispatchers.IO) {
        activity.contentResolver.openOutputStream(Uri.parse(ref.uri), "wt")?.use { it.write(text.toByteArray()) }
            ?: error(str(Res.string.error_cannot_write, ref.name))
    }

    override fun shareText(text: String, subject: String) {
        val send = Intent(Intent.ACTION_SEND).setType("text/plain")
            .putExtra(Intent.EXTRA_TEXT, text)
            .putExtra(Intent.EXTRA_SUBJECT, subject)
        activity.startActivity(Intent.createChooser(send, subject))
    }

    override fun shareFile(ref: FileRef) {
        val uri = Uri.parse(ref.uri)
        val send = Intent(Intent.ACTION_SEND).setType("application/octet-stream")
            .putExtra(Intent.EXTRA_STREAM, uri)
            .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        send.clipData = ClipData.newRawUri(ref.name, uri)
        activity.startActivity(Intent.createChooser(send, ref.name))
    }

    override fun copyToClipboard(label: String, text: String, sensitive: Boolean) {
        val cm = activity.getSystemService(ClipboardManager::class.java)
        val clip = ClipData.newPlainText(label, text)
        if (sensitive && Build.VERSION.SDK_INT >= 24) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
            }
        }
        cm.setPrimaryClip(clip)
    }

    override fun readClipboard(): String? {
        val cm = activity.getSystemService(ClipboardManager::class.java)
        val item = cm.primaryClip?.takeIf { it.itemCount > 0 }?.getItemAt(0) ?: return null
        return item.coerceToText(activity)?.toString()?.takeIf { it.isNotEmpty() }
    }

    override fun formatDate(epochSeconds: Long): String =
        DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(epochSeconds * 1000))

    override fun formatDateTime(epochSeconds: Long): String =
        DateFormat.getDateTimeInstance(DateFormat.MEDIUM, DateFormat.SHORT).format(Date(epochSeconds * 1000))

    override fun nowSeconds(): Long = System.currentTimeMillis() / 1000

    override val appVersion: String by lazy {
        runCatching { activity.packageManager.getPackageInfo(activity.packageName, 0).versionName }.getOrNull().orEmpty()
    }

    private val apiPerms by lazy { org.openseal.app.api.ApiPermissions(activity) }

    override fun apiApps(): List<Pair<String, String>> = apiPerms.allowed().map { it to apiPerms.label(it) }

    override fun revokeApiApp(pkg: String) = apiPerms.revoke(pkg)

    override fun forgetApiPassphrases() = org.openseal.app.api.ApiState.forgetAll()

    override suspend fun httpGet(url: String): HttpResponse? = withContext(Dispatchers.IO) {
        runCatching {
            val c = java.net.URL(url).openConnection() as java.net.HttpURLConnection
            c.connectTimeout = 10_000
            c.readTimeout = 15_000
            c.instanceFollowRedirects = true
            c.setRequestProperty("User-Agent", "OpenSeal")
            try {
                val code = c.responseCode
                val body = if (code in 200..299) c.inputStream.use { readLimited(it, 4 shl 20) } else ByteArray(0)
                HttpResponse(code, body)
            } finally {
                c.disconnect()
            }
        }.getOrNull()
    }

    private fun readLimited(s: java.io.InputStream, max: Int): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = s.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
            if (out.size() > max) error("response too large")
        }
        return out.toByteArray()
    }

    override fun sha1(data: ByteArray): ByteArray = java.security.MessageDigest.getInstance("SHA-1").digest(data)

    override fun plusYears(epochSeconds: Long, years: Int): Long =
        java.util.Calendar.getInstance().apply { timeInMillis = epochSeconds * 1000; add(java.util.Calendar.YEAR, years) }
            .timeInMillis / 1000

    override fun formatSize(bytes: Long): String = Formatter.formatShortFileSize(activity, bytes)
}
