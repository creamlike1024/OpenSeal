package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.ListItem
import androidx.compose.material3.ListItemDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import org.openseal.app.LocalApp

/** Apps allowed to use the OpenPGP API, and the passphrases it keeps unlocked. */
@Composable
fun ApiAppsScreen(nav: NavController) {
    val app = LocalApp.current
    var apps by remember { mutableStateOf(app.platform.apiApps()) }
    var revoking by remember { mutableStateOf<Pair<String, String>?>(null) }
    ScreenScaffold(str(Res.string.api_apps_title), onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            Text(
                str(Res.string.api_apps_intro) +
                    str(Res.string.api_apps_how),
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            if (apps.isEmpty()) {
                Text(str(Res.string.api_apps_none), modifier = Modifier.padding(vertical = 16.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            apps.forEach { a ->
                ListItem(
                    headlineContent = { Text(a.second) },
                    supportingContent = { Text(a.first) },
                    trailingContent = { TextButton(onClick = { revoking = a }) { Text(str(Res.string.action_revoke)) } },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            SectionTitle(str(Res.string.api_apps_passphrases))
            Text(
                str(Res.string.api_apps_passphrases_note),
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { app.platform.forgetApiPassphrases(); app.toast(str(Res.string.msg_cleared)) }) { Text(str(Res.string.action_clear_now)) }
        }
    }
    revoking?.let { a ->
        ConfirmDialog(
            title = str(Res.string.api_revoke_title), text = str(Res.string.api_revoke_text, a.second),
            confirm = str(Res.string.action_revoke), destructive = true,
            onDismiss = { revoking = null },
            onConfirm = { app.platform.revokeApiApp(a.first); apps = app.platform.apiApps(); revoking = null },
        )
    }
}
