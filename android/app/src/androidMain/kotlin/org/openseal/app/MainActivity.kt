package org.openseal.app

import android.app.Application
import android.content.Intent
import android.hardware.usb.UsbManager
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.runtime.DisposableEffect
import android.graphics.Color
import androidx.core.content.IntentCompat
import androidx.lifecycle.lifecycleScope
import org.openseal.app.core.CoreBridge
import org.openseal.app.core.Input
import org.openseal.app.core.SealClient
import org.openseal.app.ui.App
import org.openseal.core.seal.Seal

class OpenSealApp : Application() {
    private var locales: String? = null

    override fun onCreate() {
        super.onCreate()
        loadStrings()
        Seal.init(filesDir.absolutePath)
        // Debug builds log every CCID message to logcat (tag GoLog), secrets redacted.
        if (applicationInfo.flags and android.content.pm.ApplicationInfo.FLAG_DEBUGGABLE != 0) Seal.setTrace(true)
    }

    override fun onConfigurationChanged(newConfig: android.content.res.Configuration) {
        super.onConfigurationChanged(newConfig)
        loadStrings()
    }

    /** The interface text in the system's language; activities recreated on a change see it. */
    private fun loadStrings() {
        val now = resources.configuration.locales.toLanguageTags()
        if (now == locales) return
        locales = now
        kotlinx.coroutines.runBlocking { Strings.load() }
    }
}

/** The gomobile-generated binding of the Go core. */
internal val goBridge = CoreBridge { method, request -> String(Seal.call(method, request.toByteArray())) }

class MainActivity : ComponentActivity() {
    private lateinit var state: AppState
    private lateinit var cards: AndroidCards

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val files = AndroidFiles(this)
        val platform = AndroidPlatform(this, files)
        cards = AndroidCards(this) { attached ->
            if (::state.isInitialized) state.cardAttached = attached
        }
        state = AppState(SealClient(goBridge, files, cards), platform, lifecycleScope)
        state.nfcPresent = cards.nfcPresent
        cards.onNfc = { st, cancel -> runOnUiThread { state.nfcState = st; state.cancelNfc = cancel } }
        cards.refresh()
        if (savedInstanceState == null) handle(intent)
        setContent {
            // The activity is not recreated on a theme change (configChanges
            // uiMode), so the system bars follow the theme from here.
            val dark = isSystemInDarkTheme()
            DisposableEffect(dark) {
                enableEdgeToEdge(
                    statusBarStyle = SystemBarStyle.auto(Color.TRANSPARENT, Color.TRANSPARENT) { dark },
                    navigationBarStyle = SystemBarStyle.auto(LIGHT_SCRIM, DARK_SCRIM) { dark },
                )
                onDispose {}
            }
            App(state)
        }
    }

    override fun onResume() {
        super.onResume()
        // NFC may have been switched on or off in the settings meanwhile.
        state.nfcEnabled = cards.nfcEnabled
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        handle(intent)
    }

    private fun handle(intent: Intent?) {
        intent ?: return
        val files = (state.platform as AndroidPlatform).files
        when (intent.action) {
            UsbManager.ACTION_USB_DEVICE_ATTACHED -> {
                cards.refresh()
                state.cardEvents++
                state.openCards++
            }
            Intent.ACTION_VIEW -> intent.data?.let { state.receive(Input.File(files.describe(it))) }
            Intent.ACTION_SEND -> {
                val uri = IntentCompat.getParcelableExtra(intent, Intent.EXTRA_STREAM, Uri::class.java)
                val text = intent.getStringExtra(Intent.EXTRA_TEXT)
                when {
                    uri != null -> state.receive(Input.File(files.describe(uri)))
                    !text.isNullOrEmpty() -> state.receive(Input.Text(text))
                }
            }
        }
    }
}

// The scrims AndroidX uses behind a three-button navigation bar.
private val LIGHT_SCRIM = Color.argb(0xE6, 0xFF, 0xFF, 0xFF)
private val DARK_SCRIM = Color.argb(0x80, 0x1B, 0x1B, 0x1B)
