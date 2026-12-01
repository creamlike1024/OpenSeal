package org.openseal.app.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.Search
import androidx.compose.material3.Card
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.ImportResult
import org.openseal.app.core.Input
import org.openseal.app.core.KeyLookup
import org.openseal.app.core.LookupAttempt
import org.openseal.app.core.LookupHit
import org.openseal.app.errorText

/**
 * Finds public keys online. With [initial] set (a fingerprint), it looks
 * at once: that is how a stored key is updated.
 */
@Composable
fun LookupScreen(nav: NavController, initial: String) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val lookup = remember { KeyLookup(app.platform, app.client) }
    var query by remember { mutableStateOf(initial) }
    var busy by remember { mutableStateOf(false) }
    var results by remember { mutableStateOf<List<LookupAttempt>?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    val updating = initial.isNotEmpty()

    fun search() {
        val q = KeyLookup.parse(query) ?: run { error = "请输入邮箱地址、完整指纹或 16 位密钥 ID"; return }
        val withEmails = if (q is KeyLookup.Query.Fingerprint) {
            q.copy(emails = app.key(q.hex)?.userIds.orEmpty().filter { !it.revoked }.map { it.email }.filter { it.isNotBlank() })
        } else q
        error = null
        busy = true
        results = null
        scope.launch {
            runCatching { lookup.lookup(withEmails) }
                .onSuccess { results = it }
                .onFailure { error = errorText(it) }
            busy = false
        }
    }

    fun import(hit: LookupHit, r: ImportResult) {
        scope.launch {
            runCatching { app.client.importKeys(Input.Data(hit.data), listOf(r.key.fingerprint)) }
                .onSuccess { done ->
                    app.refreshKeys()
                    app.toast(if (done.firstOrNull()?.status == "new") "已导入 ${r.key.displayName}" else "已更新 ${r.key.displayName}")
                    // Show the key as it is now.
                    results = results?.map { a ->
                        if (a.hit !== hit) a else a.copy(hit = hit.copy(keys = hit.keys.map {
                            if (it.key.fingerprint == r.key.fingerprint) it.copy(status = "unchanged") else it
                        }))
                    }
                }
                .onFailure { app.toast(errorText(it)) }
        }
    }

    LaunchedEffect(Unit) { if (updating) search() }

    ScreenScaffold(if (updating) "从网络更新密钥" else "在线查找公钥", onBack = { nav.popBackStack() }) { pad ->
        FormColumn(pad) {
            OutlinedTextField(
                query, { query = it; error = null },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                label = { Text("邮箱、指纹或密钥 ID") },
                singleLine = true,
                isError = error != null,
                supportingText = error?.let { { Text(it) } },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Search),
                keyboardActions = KeyboardActions(onSearch = { search() }),
                trailingIcon = { IconButton(onClick = ::search, enabled = !busy) { Icon(Icons.Outlined.Search, "查找") } },
            )
            Text(
                "按邮箱查找时，会向该邮箱所在的域名（Web Key Directory）和 keys.openpgp.org 询问这个地址；" +
                    "按指纹或密钥 ID 查找只询问 keys.openpgp.org。找到的密钥要你确认后才会导入。",
                style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (busy) Row(Modifier.padding(top = 24.dp), verticalAlignment = Alignment.CenterVertically) {
                CircularProgressIndicator(Modifier.size(20.dp), strokeWidth = 2.dp)
                Spacer(Modifier.width(12.dp))
                Text("正在查找…")
            }
            results?.let { list ->
                if (list.none { it.hit != null }) {
                    Text(
                        "没有找到公钥。" + list.mapNotNull { a -> a.error?.let { "${a.source.label}：$it" } }.joinToString("；"),
                        Modifier.padding(top = 24.dp),
                    )
                }
                list.forEach { a -> AttemptCard(a, ::import) }
            }
        }
    }
}

@Composable
private fun AttemptCard(a: LookupAttempt, onImport: (LookupHit, ImportResult) -> Unit) {
    val hit = a.hit ?: return
    SectionTitle("来自 ${a.source.label}")
    hit.keys.forEach { r ->
        Card(Modifier.fillMaxWidth().padding(bottom = 8.dp)) {
            Column {
                KeyRow(r.key, onClick = null)
                Row(
                    Modifier.fillMaxWidth().padding(start = 16.dp, end = 16.dp, bottom = 12.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp), verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        formatFingerprint(r.key.fingerprint).replace("\n", " "),
                        Modifier.weight(1f), style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    when (r.status) {
                        "new" -> FilledTonalButton(onClick = { onImport(hit, r) }) { Text("导入") }
                        "updated", "secret_added" -> FilledTonalButton(onClick = { onImport(hit, r) }) { Text("更新") }
                        else -> Text("已是最新", style = MaterialTheme.typography.labelLarge)
                    }
                }
            }
        }
    }
    Spacer(Modifier.height(4.dp))
}
