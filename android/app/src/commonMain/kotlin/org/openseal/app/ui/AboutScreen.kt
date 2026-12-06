package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalUriHandler
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import org.openseal.app.LocalApp

/** A third-party component shipped in the app, its home page, and its license text in files/licenses. */
private class Component(val name: String, val holder: String, val license: String, val file: String, val url: String)

/** The app's own license (LICENSE at the top of the repository). */
private val appLicense = Component("OpenSeal", "creamlike1024", "GPL-3.0-or-later", "gpl-3.0.txt", SOURCE_URL)

/** Where the app's source is published. */
const val SOURCE_URL = "https://github.com/creamlike1024/OpenSeal"

// What the APK contains: the Go core (scripts/build-core.sh; go list -deps ./seal),
// the OpenPGP API classes, and the Kotlin, Compose and AndroidX libraries.
private val components = listOf(
    // third_party/go-crypto: ProtonMail's, with the changes smart cards need.
    Component("ProtonMail go-crypto", "The Go Authors, Proton AG", "BSD-3-Clause", "go-crypto.txt", "https://github.com/creamlike1024/go-crypto"),
    Component("GopenPGP", "Proton Technologies AG", "MIT", "gopenpgp.txt", "https://github.com/ProtonMail/gopenpgp"),
    Component("CIRCL", "Cloudflare", "BSD-3-Clause", "circl.txt", "https://github.com/cloudflare/circl"),
    Component("go-ccid", "creamlike1024", "MIT", "go-ccid.txt", "https://github.com/creamlike1024/go-ccid"),
    Component("Go, golang.org/x/crypto, x/sys, x/mobile", "The Go Authors", "BSD-3-Clause", "go.txt", "https://go.dev"),
    Component("OpenPGP API (openpgp-api)", "Dominik Schürmann", "Apache-2.0", "apache-2.0.txt", "https://github.com/open-keychain/openpgp-api"),
    Component("Kotlin, kotlinx.coroutines, kotlinx.serialization", "JetBrains", "Apache-2.0", "apache-2.0.txt", "https://kotlinlang.org"),
    Component("Compose Multiplatform, Jetpack Compose, Material Icons", "JetBrains, Google", "Apache-2.0", "apache-2.0.txt", "https://github.com/JetBrains/compose-multiplatform"),
    Component("AndroidX Activity, Core, Lifecycle, Navigation", "Google", "Apache-2.0", "apache-2.0.txt", "https://developer.android.com/jetpack/androidx"),
)

/** Opens a web page in the browser, saying so when there is none. */
@Composable
private fun rememberOpenUrl(): (String) -> Unit {
    val app = LocalApp.current
    val uri = LocalUriHandler.current
    return remember(uri) { { url -> runCatching { uri.openUri(url) }.onFailure { app.toast(str(Res.string.about_no_browser)) } } }
}

/** The app's name, icon and version, and the licenses of what it is built from. */
@Composable
fun AboutScreen(nav: NavController) {
    val app = LocalApp.current
    var shown by remember { mutableStateOf<Component?>(null) }
    val open = rememberOpenUrl()
    ScreenScaffold(str(Res.string.about_title), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            Column(Modifier.fillMaxWidth().padding(top = 16.dp, bottom = 8.dp), horizontalAlignment = Alignment.CenterHorizontally) {
                Box(
                    Modifier.size(96.dp).clip(RoundedCornerShape(28.dp)).background(Color(0xFF006A60)),
                    contentAlignment = Alignment.Center,
                ) {
                    // The adaptive icon's foreground fills 108 of which the visible part is 72.
                    Icon(AppIcons.Seal, null, Modifier.size(144.dp), tint = Color.Unspecified)
                }
                Spacer(Modifier.height(16.dp))
                Text("OpenSeal", style = MaterialTheme.typography.headlineMedium)
                Text(
                    str(Res.string.about_version, app.platform.appVersion),
                    style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(Modifier.height(12.dp))
                Text(
                    str(Res.string.about_description), textAlign = TextAlign.Center,
                    style = MaterialTheme.typography.bodyMedium,
                )
            }

            SectionTitle(str(Res.string.about_source))
            ListItem(
                leadingContent = { Icon(AppIcons.OpenInNew, null) },
                headlineContent = { Text(str(Res.string.about_source_link)) },
                supportingContent = { Text(SOURCE_URL.removePrefix("https://")) },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                modifier = Modifier.clickable { open(SOURCE_URL) },
            )
            ListItem(
                leadingContent = { Icon(AppIcons.Description, null) },
                headlineContent = { Text(str(Res.string.about_app_license)) },
                supportingContent = { Text(appLicense.license) },
                colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                modifier = Modifier.clickable { shown = appLicense },
            )

            SectionTitle(str(Res.string.about_licenses))
            components.forEach { c ->
                ListItem(
                    headlineContent = { Text(c.name) },
                    supportingContent = { Text("${c.license} · © ${c.holder}") },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                    modifier = Modifier.clickable { shown = c },
                    trailingContent = {
                        IconButton(onClick = { open(c.url) }) { Icon(AppIcons.OpenInNew, str(Res.string.about_open_home, c.name)) }
                    },
                )
            }
        }
    }
    shown?.let { c -> LicenseDialog(c) { shown = null } }
}

@Composable
private fun LicenseDialog(c: Component, onDismiss: () -> Unit) {
    var text by remember(c) { mutableStateOf<String?>(null) }
    LaunchedEffect(c) {
        text = runCatching { Res.readBytes("files/licenses/${c.file}").decodeToString() }.getOrElse { it.message.orEmpty() }
    }
    AlertDialog(
        onDismissRequest = onDismiss,
        title = { Text(c.name) },
        text = {
            val t = text
            if (t == null) Box(Modifier.fillMaxWidth(), contentAlignment = Alignment.Center) { CircularProgressIndicator() }
            else Text(
                t, Modifier.heightIn(max = 480.dp).verticalScroll(rememberScrollState()),
                style = MaterialTheme.typography.bodySmall, fontFamily = FontFamily.Monospace,
            )
        },
        confirmButton = { TextButton(onClick = onDismiss) { Text(str(Res.string.action_ok)) } },
    )
}
