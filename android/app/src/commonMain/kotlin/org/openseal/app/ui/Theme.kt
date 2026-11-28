package org.openseal.app.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.ColorScheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/** Dynamic (wallpaper) colors where the platform has them. */
@Composable
expect fun platformColorScheme(dark: Boolean): ColorScheme?

// A deep teal seal-wax palette for devices without dynamic color.
private val Light = lightColorScheme(
    primary = Color(0xFF006A60),
    onPrimary = Color.White,
    primaryContainer = Color(0xFF9EF2E4),
    onPrimaryContainer = Color(0xFF00201C),
    secondary = Color(0xFF4A635F),
    secondaryContainer = Color(0xFFCCE8E2),
    onSecondaryContainer = Color(0xFF05201C),
    tertiary = Color(0xFF8B5000),
    tertiaryContainer = Color(0xFFFFDCBE),
    onTertiaryContainer = Color(0xFF2C1600),
    background = Color(0xFFF4FBF8),
    surface = Color(0xFFF4FBF8),
)

private val Dark = darkColorScheme(
    primary = Color(0xFF82D5C8),
    onPrimary = Color(0xFF003731),
    primaryContainer = Color(0xFF005048),
    onPrimaryContainer = Color(0xFF9EF2E4),
    secondary = Color(0xFFB1CCC6),
    secondaryContainer = Color(0xFF334B47),
    onSecondaryContainer = Color(0xFFCCE8E2),
    tertiary = Color(0xFFFFB870),
    tertiaryContainer = Color(0xFF6A3C00),
    onTertiaryContainer = Color(0xFFFFDCBE),
)

@Composable
fun OpenSealTheme(content: @Composable () -> Unit) {
    val dark = isSystemInDarkTheme()
    val scheme = platformColorScheme(dark) ?: if (dark) Dark else Light
    MaterialTheme(colorScheme = scheme, content = content)
}

/** Colors for signature results, readable on both themes. */
object StatusColors {
    @Composable fun good() = if (isSystemInDarkTheme()) Color(0xFF7DDC8A) else Color(0xFF1B6D2F)
    @Composable fun goodContainer() = if (isSystemInDarkTheme()) Color(0xFF0E3A18) else Color(0xFFD6F5D9)
    @Composable fun warn() = if (isSystemInDarkTheme()) Color(0xFFFFC26B) else Color(0xFF7A4A00)
    @Composable fun warnContainer() = if (isSystemInDarkTheme()) Color(0xFF3F2A00) else Color(0xFFFFEBC9)
}
