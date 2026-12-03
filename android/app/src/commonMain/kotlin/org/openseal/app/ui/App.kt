@file:OptIn(ExperimentalMaterial3Api::class)

package org.openseal.app.ui

import org.openseal.app.res.*
import org.openseal.app.str
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.Edit
import androidx.compose.material.icons.outlined.Lock
import androidx.compose.material.icons.outlined.Share
import androidx.compose.material.icons.outlined.Build
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.ListItem
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.collectAsState
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.unit.dp
import androidx.navigation.NavController
import androidx.navigation.NavDestination.Companion.hasRoute
import androidx.navigation.NavGraph.Companion.findStartDestination
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import androidx.navigation.toRoute
import kotlinx.coroutines.launch
import kotlinx.serialization.Serializable
import org.openseal.app.AppState
import org.openseal.app.LocalApp
import org.openseal.app.core.Input

@Serializable object ToolsRoute
@Serializable object KeysRoute
@Serializable object CardRoute
@Serializable object EncryptRoute
@Serializable object DecryptRoute
@Serializable object SignRoute
@Serializable object VerifyRoute
@Serializable object CreateKeyRoute
@Serializable object ApiAppsRoute
@Serializable object AboutRoute
@Serializable data class LookupRoute(val query: String = "")
@Serializable data class KeyDetailRoute(val fingerprint: String)

private data class Tab(val route: Any, val label: String, val icon: ImageVector)

private val tabs get() = listOf(
    Tab(ToolsRoute, str(Res.string.tab_tools), Icons.Outlined.Build),
    Tab(KeysRoute, str(Res.string.tab_keys), AppIcons.VpnKey),
    Tab(CardRoute, str(Res.string.tab_card), AppIcons.SdCard),
)

/** What to do with an input that is neither encrypted nor signed. */
sealed interface Prompt {
    data class Plain(val input: Input) : Prompt
    data class Keys(val input: Input) : Prompt
}

@Composable
fun App(app: AppState) {
    OpenSealTheme {
        CompositionLocalProvider(LocalApp provides app) {
            val nav = rememberNavController()
            val entry by nav.currentBackStackEntryAsState()
            val dest = entry?.destination
            val topLevel = dest == null || tabs.any { t -> dest.hasRoute(t.route::class) }
            var prompt by remember { mutableStateOf<Prompt?>(null) }
            val router = remember(nav) { InputRouter(app, nav) { prompt = it } }

            LaunchedEffect(Unit) { app.refreshKeys() }
            LaunchedEffect(app.incoming) { app.incoming?.let { router.route(it.input) } }
            LaunchedEffect(app.openCards) { if (app.openCards > 0) nav.goTab(CardRoute) }

            Scaffold(
                contentWindowInsets = WindowInsets(0),
                snackbarHost = {
                    // Without the bottom bar nothing else keeps the snackbar above the system navigation.
                    SnackbarHost(app.snackbar, if (topLevel) Modifier else Modifier.windowInsetsPadding(WindowInsets.navigationBars))
                },
                bottomBar = {
                    if (topLevel) NavigationBar {
                        tabs.forEach { t ->
                            NavigationBarItem(
                                selected = dest?.hasRoute(t.route::class) == true,
                                onClick = { nav.goTab(t.route) },
                                icon = { Icon(t.icon, null) },
                                label = { Text(t.label) },
                            )
                        }
                    }
                },
            ) { pad ->
                NavHost(nav, startDestination = ToolsRoute, modifier = Modifier.padding(pad)) {
                    composable<ToolsRoute> { ToolsScreen(nav, router) }
                    composable<KeysRoute> { KeysScreen(nav) }
                    composable<CardRoute> { CardScreen(nav) }
                    composable<EncryptRoute> { EncryptScreen(nav) }
                    composable<DecryptRoute> { DecryptScreen(nav) }
                    composable<SignRoute> { SignScreen(nav) }
                    composable<VerifyRoute> { VerifyScreen(nav) }
                    composable<CreateKeyRoute> { CreateKeyScreen(nav) }
                    composable<ApiAppsRoute> { ApiAppsScreen(nav) }
                    composable<AboutRoute> { AboutScreen(nav) }
                    composable<LookupRoute> { LookupScreen(nav, it.toRoute<LookupRoute>().query) }
                    composable<KeyDetailRoute> { KeyDetailScreen(nav, it.toRoute<KeyDetailRoute>().fingerprint) }
                }
            }

            NfcPrompt()

            when (val p = prompt) {
                is Prompt.Plain -> AlertDialog(
                    onDismissRequest = { prompt = null },
                    title = { Text(str(Res.string.route_prompt_title)) },
                    text = { Text(str(Res.string.route_prompt_text)) },
                    confirmButton = {
                        TextButton(onClick = { prompt = null; app.pendingInput = p.input; nav.navigate(EncryptRoute) }) { Text(str(Res.string.action_encrypt)) }
                    },
                    dismissButton = {
                        Row {
                            TextButton(onClick = { prompt = null; app.pendingInput = p.input; nav.navigate(SignRoute) }) { Text(str(Res.string.action_sign)) }
                            TextButton(onClick = { prompt = null }) { Text(str(Res.string.action_cancel)) }
                        }
                    },
                )
                is Prompt.Keys -> ImportFlow(p.input, onDone = { prompt = null; nav.goTab(KeysRoute) }, onCancel = { prompt = null })
                null -> {}
            }
        }
    }
}

/**
 * Switches to a top-level tab. The start tab is reached by popping: navigating
 * to it with restoreState would bring back the stack that was just saved.
 */
fun NavController.goTab(route: Any) {
    if (route == ToolsRoute) {
        popBackStack(ToolsRoute, inclusive = false)
        return
    }
    navigate(route) {
        popUpTo(graph.findStartDestination().id) { saveState = true }
        launchSingleTop = true
        restoreState = true
    }
}

/** Sends an input to the screen that handles its kind. */
class InputRouter(private val app: AppState, private val nav: NavController, private val prompt: (Prompt?) -> Unit) {
    suspend fun route(input: Input) {
        val kind = runCatching { app.client.inspect(input).kind }.getOrElse { "unknown" }
        when (kind) {
            "encrypted" -> { app.pendingInput = input; nav.navigate(DecryptRoute) }
            "signed", "cleartext", "signature" -> { app.pendingInput = input; nav.navigate(VerifyRoute) }
            "public_key", "secret_key" -> prompt(Prompt.Keys(input))
            else -> prompt(Prompt.Plain(input))
        }
    }
}

/** A screen with a top app bar; top-level screens leave the bottom inset to the navigation bar. */
@Composable
fun ScreenScaffold(
    title: String,
    onBack: (() -> Unit)? = null,
    actions: @Composable () -> Unit = {},
    fab: @Composable () -> Unit = {},
    content: @Composable (PaddingValues) -> Unit,
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(title) },
                navigationIcon = {
                    if (onBack != null) IconButton(onClick = onBack) { Icon(Icons.AutoMirrored.Outlined.ArrowBack, str(Res.string.action_back)) }
                },
                actions = { actions() },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = MaterialTheme.colorScheme.surface),
            )
        },
        floatingActionButton = fab,
        contentWindowInsets = if (onBack == null) WindowInsets(0) else androidx.compose.material3.ScaffoldDefaults.contentWindowInsets,
        content = content,
    )
}

/** Standard scrolling body of a form-like screen. */
@Composable
fun FormColumn(pad: PaddingValues, content: @Composable androidx.compose.foundation.layout.ColumnScope.() -> Unit) {
    Column(
        Modifier.fillMaxSize().padding(pad).imePadding().verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp).padding(bottom = 32.dp),
        content = content,
    )
}

@Composable
private fun ToolsScreen(nav: NavController, router: InputRouter) {
    val app = LocalApp.current
    val scope = rememberCoroutineScope()
    val keys by app.keys.collectAsState()
    ScreenScaffold("OpenSeal", actions = {
        IconButton(onClick = { nav.navigate(AboutRoute) }) { Icon(AppIcons.Info, str(Res.string.about_title)) }
    }) { pad ->
        FormColumn(pad) {
            ElevatedCard(
                onClick = { scope.launch { app.platform.pickFile()?.let { router.route(Input.File(it)) } } },
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp),
                colors = CardDefaults.elevatedCardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
            ) {
                Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
                    Icon(AppIcons.InsertDriveFile, null, Modifier.size(36.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
                    Spacer(Modifier.width(16.dp))
                    Column {
                        Text(str(Res.string.tools_open_file), style = MaterialTheme.typography.titleLarge, color = MaterialTheme.colorScheme.onPrimaryContainer)
                        Text(
                            str(Res.string.tools_open_file_hint),
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    }
                }
            }

            SectionTitle(str(Res.string.tools_actions))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ActionTile(str(Res.string.action_encrypt), str(Res.string.tools_encrypt_hint), Icons.Outlined.Lock, Modifier.weight(1f)) { nav.navigate(EncryptRoute) }
                ActionTile(str(Res.string.action_decrypt), str(Res.string.tools_decrypt_hint), AppIcons.LockOpen, Modifier.weight(1f)) { nav.navigate(DecryptRoute) }
            }
            Spacer(Modifier.height(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                ActionTile(str(Res.string.action_sign), str(Res.string.tools_sign_hint), Icons.Outlined.Edit, Modifier.weight(1f)) { nav.navigate(SignRoute) }
                ActionTile(str(Res.string.action_verify), str(Res.string.tools_verify_hint), AppIcons.Verified, Modifier.weight(1f)) { nav.navigate(VerifyRoute) }
            }

            if (app.keysLoaded && keys.none { it.isOwn }) {
                SectionTitle(str(Res.string.tools_get_started))
                Card(Modifier.fillMaxWidth()) {
                    ListItem(
                        leadingContent = { Icon(AppIcons.Key, null) },
                        headlineContent = { Text(str(Res.string.tools_no_key_title)) },
                        supportingContent = { Text(str(Res.string.tools_no_key_text)) },
                        colors = androidx.compose.material3.ListItemDefaults.colors(containerColor = androidx.compose.ui.graphics.Color.Transparent),
                    )
                    Row(Modifier.padding(start = 16.dp, end = 16.dp, bottom = 16.dp), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = { nav.navigate(CreateKeyRoute) }) { Text(str(Res.string.action_create_key)) }
                        TextButton(onClick = { nav.goTab(KeysRoute) }) { Text(str(Res.string.action_import)) }
                    }
                }
            }

            SectionTitle(str(Res.string.tools_other_apps))
            Card(onClick = { nav.navigate(ApiAppsRoute) }, modifier = Modifier.fillMaxWidth()) {
                ListItem(
                    leadingContent = { Icon(Icons.Outlined.Share, null) },
                    headlineContent = { Text(str(Res.string.api_apps_title)) },
                    supportingContent = { Text(str(Res.string.tools_other_apps_hint)) },
                    colors = androidx.compose.material3.ListItemDefaults.colors(containerColor = androidx.compose.ui.graphics.Color.Transparent),
                )
            }
        }
    }
}

@Composable
private fun ActionTile(title: String, subtitle: String, icon: ImageVector, modifier: Modifier, onClick: () -> Unit) {
    Card(onClick = onClick, modifier = modifier) {
        Column(Modifier.padding(16.dp)) {
            Box(Modifier.size(40.dp), contentAlignment = Alignment.CenterStart) {
                Icon(icon, null, Modifier.size(28.dp), tint = MaterialTheme.colorScheme.primary)
            }
            Spacer(Modifier.height(8.dp))
            Text(title, style = MaterialTheme.typography.titleMedium)
            Text(subtitle, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        }
    }
}

/** Shown while an operation waits for, or talks to, a card over NFC. */
@Composable
internal fun NfcPrompt() {
    val app = LocalApp.current
    val st = app.nfcState
    if (st == org.openseal.app.NfcState.IDLE) return
    AlertDialog(
        onDismissRequest = {},
        icon = { Icon(AppIcons.SdCard, null) },
        title = { Text(if (st == org.openseal.app.NfcState.WAITING) str(Res.string.nfc_hold_title) else str(Res.string.nfc_reading_title)) },
        text = {
            Row(verticalAlignment = Alignment.CenterVertically) {
                androidx.compose.material3.CircularProgressIndicator(Modifier.size(24.dp), strokeWidth = 3.dp)
                Spacer(Modifier.width(16.dp))
                Text(
                    if (st == org.openseal.app.NfcState.WAITING) str(Res.string.nfc_hold_text)
                    else str(Res.string.nfc_reading_text),
                )
            }
        },
        confirmButton = {},
        dismissButton = {
            if (st == org.openseal.app.NfcState.WAITING) TextButton(onClick = { app.cancelNfc?.invoke() }) { Text(str(Res.string.action_cancel)) }
        },
    )
}
