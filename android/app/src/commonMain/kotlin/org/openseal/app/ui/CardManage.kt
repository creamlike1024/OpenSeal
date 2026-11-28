package org.openseal.app.ui

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import org.openseal.app.LocalApp
import org.openseal.app.core.CardKeyResult
import org.openseal.app.core.CardRead
import org.openseal.app.core.KeyInfo
import org.openseal.app.core.SealException
import org.openseal.app.errorText

const val DEFAULT_PIN_HINT = "新卡的默认 PIN 是 123456，管理员 PIN 是 12345678。"

/** Errors that leave a card dialog open for another try. */
private val retryable = setOf(
    "wrong_pin", "wrong_admin_pin", "wrong_reset_code", "pin_too_short", "bad_passphrase",
    "no_card", "usb_denied", "card_removed", "card_busy", "card_timeout", "nfc_disabled", "nfc_lost", "nfc_cancelled", "cancelled",
)

/**
 * A dialog that runs one card operation: it stays open while busy, shows
 * errors the user can fix in place, and closes on success.
 */
@Composable
fun CardOpDialog(
    title: String,
    confirm: String,
    enabled: Boolean,
    destructive: Boolean = false,
    onDismiss: () -> Unit,
    onDone: (CardKeyResult) -> Unit,
    run: suspend () -> CardKeyResult,
    /** Lets a dialog handle an error itself (true: handled). */
    onError: (SealException) -> Boolean = { false },
    content: @Composable ColumnScope.() -> Unit,
) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    var busy by remember { mutableStateOf(false) }
    var error by remember { mutableStateOf<String?>(null) }
    AlertDialog(
        onDismissRequest = { if (!busy) onDismiss() },
        title = { Text(title) },
        text = {
            Column(Modifier.verticalScroll(rememberScrollState()), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                content()
                error?.let { Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium) }
                if (busy) Text("正在操作智能卡…请不要拔出或移开卡片。", style = MaterialTheme.typography.bodySmall)
            }
        },
        confirmButton = {
            TextButton(
                enabled = enabled && !busy,
                onClick = {
                    busy = true
                    error = null
                    scope.launch {
                        try {
                            onDone(run())
                        } catch (e: CancellationException) {
                            throw e
                        } catch (e: SealException) {
                            if (!onError(e)) {
                                if (e.code in retryable) error = errorText(e)
                                else { onDismiss(); app.toast(errorText(e)) }
                            }
                        } catch (e: Exception) {
                            onDismiss(); app.toast(errorText(e))
                        } finally {
                            busy = false
                        }
                    }
                },
            ) { Text(if (busy) "处理中…" else confirm, color = if (destructive) MaterialTheme.colorScheme.error else Color.Unspecified) }
        },
        dismissButton = {
            TextButton(onClick = { if (busy) scope.launch { runCatching { app.client.cancelCard() } } else onDismiss() }) { Text("取消") }
        },
    )
}

@Composable
private fun Hint(text: String) =
    Text(text, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)

@Composable
private fun CheckRow(checked: Boolean, onChange: (Boolean) -> Unit, text: String) {
    Row(Modifier.fillMaxWidth().clickable { onChange(!checked) }, verticalAlignment = Alignment.CenterVertically) {
        Checkbox(checked, onChange)
        Text(text, style = MaterialTheme.typography.bodyMedium)
    }
}

private fun newPinError(pin: String, confirm: String, min: Int): String? = when {
    pin.isNotEmpty() && pin.length < min -> "至少 $min 位"
    confirm.isNotEmpty() && confirm != pin -> "两次输入不一致"
    else -> null
}

/** which: "user" or "admin" */
@Composable
fun ChangeCardPinDialog(which: String, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    val admin = which == "admin"
    val min = if (admin) 8 else 6
    var old by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    val err = newPinError(new, confirm, min)
    CardOpDialog(
        title = if (admin) "修改管理员 PIN" else "修改 PIN",
        confirm = "修改",
        enabled = old.isNotEmpty() && new.length >= min && new == confirm,
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.changeCardPin(which, old, new) },
    ) {
        PasswordField(old, { old = it }, if (admin) "当前管理员 PIN" else "当前 PIN")
        PasswordField(new, { new = it }, if (admin) "新管理员 PIN" else "新 PIN", isError = new.isNotEmpty() && new.length < min,
            supporting = if (new.isNotEmpty() && new.length < min) "至少 $min 位" else null)
        PasswordField(confirm, { confirm = it }, "确认新 PIN", isError = err == "两次输入不一致",
            supporting = if (err == "两次输入不一致") err else null)
        Hint(DEFAULT_PIN_HINT + if (admin) "" else " PIN 输错 3 次会被锁定。")
    }
}

@Composable
fun UnblockPinDialog(hasResetCode: Boolean, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    var useReset by remember { mutableStateOf(false) }
    var secret by remember { mutableStateOf("") }
    var new by remember { mutableStateOf("") }
    var confirm by remember { mutableStateOf("") }
    CardOpDialog(
        title = "解锁 PIN",
        confirm = "设置新 PIN",
        enabled = secret.isNotEmpty() && new.length >= 6 && new == confirm,
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.unblockCardPin(if (useReset) null else secret, if (useReset) secret else null, new) },
    ) {
        Hint("用管理员 PIN 给卡设置一个新 PIN，剩余次数会恢复为 3 次。")
        if (hasResetCode) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                RadioButton(!useReset, { useReset = false; secret = "" }); Text("管理员 PIN")
                RadioButton(useReset, { useReset = true; secret = "" }); Text("重置码")
            }
        }
        PasswordField(secret, { secret = it }, if (useReset) "重置码" else "管理员 PIN")
        PasswordField(new, { new = it }, "新 PIN", supporting = if (new.isNotEmpty() && new.length < 6) "至少 6 位" else null,
            isError = new.isNotEmpty() && new.length < 6)
        PasswordField(confirm, { confirm = it }, "确认新 PIN", isError = confirm.isNotEmpty() && confirm != new)
    }
}

@Composable
fun ResetCardDialog(serial: String, adminRetries: Int, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    // With the admin PIN already blocked, forgetting it is the only way.
    var forgot by remember { mutableStateOf(adminRetries == 0) }
    var admin by remember { mutableStateOf("") }
    var ack by remember { mutableStateOf(false) }
    CardOpDialog(
        title = "恢复出厂设置？",
        confirm = "清除智能卡",
        destructive = true,
        enabled = ack && (forgot || admin.isNotEmpty()),
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.resetCard(if (forgot) null else admin) },
    ) {
        Text(
            "这会永久删除卡 $serial 上的 OpenPGP 密钥，并把 PIN 恢复为 123456、管理员 PIN 恢复为 12345678。" +
                "只存在于这张卡上的私钥无法找回，用它们加密的文件也将无法解密。",
        )
        Hint("只影响卡上的 OpenPGP 功能，不影响 FIDO、PIV 等其他功能。")
        if (adminRetries > 0) CheckRow(forgot, { forgot = it; admin = "" }, "我忘记了管理员 PIN")
        if (forgot) {
            Text(
                "将故意输错管理员 PIN 直到它被锁定（剩余 $adminRetries 次），再清除卡片。" +
                    "如果卡要求，用户 PIN 也会被锁定。一旦开始就无法撤销：即使中途失败，卡上的 OpenPGP 功能也会处于锁定状态，只能再次恢复出厂。",
                color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodyMedium,
            )
            if (app.nfcEnabled && !app.cardAttached) Hint("使用 NFC 时，请让卡片一直贴在手机上，直到完成。")
        } else {
            PasswordField(admin, { admin = it }, "管理员 PIN")
        }
        CheckRow(ack, { ack = it }, "我明白卡上的密钥会被永久删除")
    }
}

private data class CardAlgo(val id: String, val title: String, val desc: String)

private val cardAlgos = listOf(
    CardAlgo("curve25519", "Curve25519（推荐）", "生成快，YubiKey 5.2.3 以上、Nitrokey 3 等支持"),
    CardAlgo("rsa4096", "RSA 4096", "兼容老卡和老软件；卡上生成可能需要几分钟"),
    CardAlgo("rsa2048", "RSA 2048", "最广泛支持，安全性较弱"),
)

@Composable
fun GenerateOnCardDialog(card: CardRead, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    val hasKeys = card.card.keys.any { it.present }
    var name by remember { mutableStateOf("") }
    var email by remember { mutableStateOf("") }
    var algo by remember { mutableStateOf("curve25519") }
    var admin by remember { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var overwrite by remember { mutableStateOf(false) }
    val emailBad = email.isNotBlank() && !Regex("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$").matches(email.trim())
    CardOpDialog(
        title = "在卡上生成密钥",
        confirm = "生成",
        enabled = (name.isNotBlank() || email.isNotBlank()) && !emailBad && admin.isNotEmpty() && pin.isNotEmpty() && (!hasKeys || overwrite),
        destructive = hasKeys,
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.generateOnCard(admin, pin, name.trim(), email.trim(), algo, 0, overwrite) },
    ) {
        Hint("私钥在卡里生成，永远不会离开卡片，所以也无法备份。卡丢了或坏了，就只能用新密钥。")
        OutlinedTextField(name, { name = it }, label = { Text("姓名") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Next))
        OutlinedTextField(email, { email = it }, label = { Text("邮箱") }, singleLine = true, modifier = Modifier.fillMaxWidth(),
            isError = emailBad, keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Email, imeAction = ImeAction.Next))
        Text("算法", style = MaterialTheme.typography.labelLarge, modifier = Modifier.padding(top = 4.dp))
        cardAlgos.forEach { a ->
            Row(Modifier.fillMaxWidth().clickable { algo = a.id }, verticalAlignment = Alignment.CenterVertically) {
                RadioButton(algo == a.id, { algo = a.id })
                Column {
                    Text(a.title, style = MaterialTheme.typography.bodyMedium)
                    Hint(a.desc)
                }
            }
        }
        PasswordField(admin, { admin = it }, "管理员 PIN")
        PasswordField(pin, { pin = it }, "PIN", supporting = "用于给新密钥做自签名")
        Hint(DEFAULT_PIN_HINT)
        if (hasKeys) {
            Text("这张卡上已经有密钥。生成新密钥会永久替换它们。", color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            CheckRow(overwrite, { overwrite = it }, "替换卡上现有的密钥")
        }
    }
}

/** Puts a local key's secret parts on a card, as GnuPG's keytocard. */
@Composable
fun MoveToCardDialog(key: KeyInfo, onDismiss: () -> Unit, onDone: (CardKeyResult) -> Unit) {
    val app = LocalApp.current
    var pass by remember { mutableStateOf("") }
    var admin by remember { mutableStateOf("") }
    var deleteLocal by remember { mutableStateOf(true) }
    var overwriteAsked by remember { mutableStateOf(false) }
    var overwrite by remember { mutableStateOf(false) }
    CardOpDialog(
        title = "移到智能卡",
        confirm = if (overwriteAsked) "替换并写入" else "写入卡片",
        destructive = overwriteAsked,
        enabled = (!key.isProtected || pass.isNotEmpty()) && admin.isNotEmpty() && (!overwriteAsked || overwrite),
        onDismiss = onDismiss, onDone = onDone,
        run = { app.client.moveKeyToCard(key.fingerprint, pass, admin, deleteLocal, overwrite) },
        onError = { e -> if (e.code == "card_has_keys") { overwriteAsked = true; true } else false },
    ) {
        Text("把 ${key.displayName} 的签名、加密和认证私钥写入插入的智能卡。之后签名和解密都需要这张卡和它的 PIN。")
        if (key.isProtected) PasswordField(pass, { pass = it }, "密钥密码")
        PasswordField(admin, { admin = it }, "卡的管理员 PIN")
        Hint(DEFAULT_PIN_HINT)
        CheckRow(deleteLocal, { deleteLocal = it }, "写入后删除本机上的私钥")
        if (deleteLocal) Hint("删除前请先「备份私钥」。删除后，丢失这张卡就无法再解密。")
        if (overwriteAsked) {
            Text("这张卡上已经有密钥，继续会永久替换它们。", color = MaterialTheme.colorScheme.error,
                style = MaterialTheme.typography.bodyMedium, fontWeight = FontWeight.SemiBold)
            CheckRow(overwrite, { overwrite = it }, "替换卡上现有的密钥")
        }
        Spacer4()
    }
}

@Composable
private fun Spacer4() = androidx.compose.foundation.layout.Spacer(Modifier.heightIn(min = 4.dp))
