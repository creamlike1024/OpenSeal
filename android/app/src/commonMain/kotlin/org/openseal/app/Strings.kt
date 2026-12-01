package org.openseal.app

import org.jetbrains.compose.resources.StringResource
import org.jetbrains.compose.resources.getString
import org.openseal.app.res.Res
import org.openseal.app.res.allStringResources

/**
 * The user interface's text, from composeResources/values(-xx)/strings.xml
 * in the system's language. Loaded once at start (and again when the
 * language changes), so that [str] works anywhere: in composables,
 * callbacks and coroutines alike.
 */
object Strings {
    private var map: Map<StringResource, String> = emptyMap()

    /** Loads the strings of the current language. */
    suspend fun load() {
        map = Res.allStringResources.values.associateWith { getString(it) }
    }

    private val placeholder = Regex("%(\\d+)\\$[sd]")

    fun get(res: StringResource, args: Array<out Any?>): String {
        val s = map[res] ?: return res.key
        if (args.isEmpty()) return s
        return placeholder.replace(s) { m -> args.getOrNull(m.groupValues[1].toInt() - 1).toString() }
    }
}

/** A string of the interface; %1$s, %2$s… are replaced by [args]. */
fun str(res: StringResource, vararg args: Any?): String = Strings.get(res, args)
