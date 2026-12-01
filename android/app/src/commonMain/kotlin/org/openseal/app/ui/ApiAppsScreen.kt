package org.openseal.app.ui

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
    ScreenScaffold("已授权的应用", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            Text(
                "这些应用可以用你的公钥加密、验证签名，并在你输入密码或智能卡 PIN 后用私钥签名和解密。" +
                    "支持 OpenPGP API 的应用（如 K-9 Mail / Thunderbird、密码管理器）在设置里选择 OpenSeal 即可使用。",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 8.dp),
            )
            if (apps.isEmpty()) {
                Text("还没有应用使用过 OpenSeal。", modifier = Modifier.padding(vertical = 16.dp), color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
            apps.forEach { a ->
                ListItem(
                    headlineContent = { Text(a.second) },
                    supportingContent = { Text(a.first) },
                    trailingContent = { TextButton(onClick = { revoking = a }) { Text("撤销") } },
                    colors = ListItemDefaults.colors(containerColor = Color.Transparent),
                )
            }
            SectionTitle("已解锁的密码")
            Text(
                "应用使用私钥时，你输入的密码会在内存中保留 10 分钟，期间同一个密钥不再询问。",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Spacer(Modifier.height(8.dp))
            OutlinedButton(onClick = { app.platform.forgetApiPassphrases(); app.toast("已清除") }) { Text("立即清除") }
        }
    }
    revoking?.let { a ->
        ConfirmDialog(
            title = "撤销授权？", text = "「${a.second}」将不能再使用 OpenSeal，再次使用时会重新询问你。",
            confirm = "撤销", destructive = true,
            onDismiss = { revoking = null },
            onConfirm = { app.platform.revokeApiApp(a.first); apps = app.platform.apiApps(); revoking = null },
        )
    }
}
