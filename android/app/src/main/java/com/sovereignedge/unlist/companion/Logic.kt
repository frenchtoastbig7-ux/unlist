// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion

import org.json.JSONObject

// Everything in this file is plain logic with no Android behind it, so plain JUnit covers it.

/** Hosts a debug build may reach without TLS: the emulator's route to the computer it runs on. */
val DEBUG_CLEARTEXT_HOSTS = setOf("10.0.2.2")

private val HOST = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")

/**
 * Turns what the owner typed or pasted (a host name, or a whole https://… link) into the one
 * origin this app talks to: `https://host` or `https://host:port`. Null when it is not an address.
 * Always https, except for a host in [cleartextHosts], which only a debug build passes in.
 */
fun normaliseAddress(input: String, cleartextHosts: Set<String> = emptySet()): String? {
    var s = input.trim().filterNot { it.isWhitespace() }
    var scheme = ""
    val at = s.indexOf("://")
    if (at >= 0) {
        scheme = s.substring(0, at).lowercase()
        s = s.substring(at + 3)
        if (scheme != "https" && scheme != "http") return null
    }
    s = s.substringBefore('/').substringBefore('?').substringBefore('#')
    if ('@' in s) return null // never a user name or password in an address
    var host = s
    var port = -1
    val colon = s.lastIndexOf(':')
    if (colon >= 0) {
        host = s.substring(0, colon)
        port = s.substring(colon + 1).toIntOrNull()?.takeIf { it in 1..65535 } ?: return null
    }
    host = host.lowercase().trimEnd('.')
    if (host.length > 253 || !HOST.matches(host)) return null
    val clear = host in cleartextHosts && scheme != "https"
    if (clear) scheme = "http" else scheme = "https"
    if ((scheme == "https" && port == 443) || (scheme == "http" && port == 80)) port = -1
    return "$scheme://$host" + if (port > 0) ":$port" else ""
}

/** The host part of an origin made by [normaliseAddress], for showing. */
fun hostOf(origin: String): String = origin.substringAfter("://")

/** `scheme://host[:port]` of an http(s) URL, default port dropped; null for anything else. */
fun originOf(url: String): String? {
    val at = url.indexOf("://")
    if (at <= 0) return null
    val scheme = url.substring(0, at).lowercase()
    if (scheme != "https" && scheme != "http") return null
    val authority = url.substring(at + 3).substringBefore('/').substringBefore('?').substringBefore('#').lowercase()
    if (authority.isEmpty() || '@' in authority || '\\' in authority) return null
    return "$scheme://" + authority.removeSuffix(if (scheme == "https") ":443" else ":80")
}

/** True when [url] is a page of the paired computer: same scheme, host and port. */
fun sameOrigin(origin: String, url: String): Boolean = originOf(url) == origin

/**
 * A dashboard path that can be appended to the origin without changing the host: it starts with
 * exactly one slash. Anything else (it may come from another app's intent) becomes the overview.
 */
fun safePath(path: String?): String =
    if (path != null && path.startsWith("/") && !path.startsWith("//") && '\\' !in path && path.none { it.isWhitespace() || it.isISOControl() }) path else "/"

/** The path of a URL, without query or fragment. */
fun pathOf(url: String): String {
    val rest = url.substringAfter("://", "")
    val slash = rest.indexOf('/')
    return if (slash < 0) "/" else rest.substring(slash).substringBefore('?').substringBefore('#')
}

// pairing codes: the same rules as the computer's side (unlist/app/remote.py) ----------------

const val CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789" // no 0/O, 1/I/L
const val CODE_LENGTH = 8

/** Case, spaces, the dash and anything not in the alphabet are dropped. */
fun normaliseCode(text: String): String = text.uppercase().filter { it in CODE_ALPHABET }.take(CODE_LENGTH)

/** `ABCD-EFGH`; a code still being typed shows its dash once the fifth character arrives. */
fun formatCode(code: String): String = if (code.length <= 4) code else code.substring(0, 4) + "-" + code.substring(4)

// the summary --------------------------------------------------------------------------------

data class Subject(val id: String, val label: String, val score: Int, val band: String)

data class Counts(
    val listingsToReview: Int = 0,
    val accountsToReview: Int = 0,
    val requestsToApprove: Int = 0,
    val requestsOverdue: Int = 0,
    val reappeared: Int = 0,
    val removed: Int = 0,
    val breaches: Int = 0,
)

data class Summary(
    val version: String,
    val generatedAt: String,
    val device: String,
    val subjects: List<Subject>,
    val counts: Counts,
)

class NotUnlist : Exception("not unlist")

/** Reads `GET /api/summary`. Throws [NotUnlist] when the answer is not unlist's. */
fun parseSummary(text: String): Summary {
    val o = try { JSONObject(text) } catch (e: Exception) { throw NotUnlist() }
    if (o.optString("app") != "unlist") throw NotUnlist()
    val arr = o.optJSONArray("subjects")
    val subjects = (0 until (arr?.length() ?: 0)).mapNotNull { arr?.optJSONObject(it) }.map {
        Subject(
            id = it.optString("id"),
            label = it.optString("label").ifBlank { it.optString("id") },
            score = it.optInt("score", 0).coerceIn(0, 100),
            band = it.optString("band"),
        )
    }
    val c = o.optJSONObject("counts") ?: JSONObject()
    fun n(key: String) = c.optInt(key, 0).coerceAtLeast(0)
    return Summary(
        version = o.optString("version"),
        generatedAt = o.optString("generated_at"),
        device = o.optString("device"),
        subjects = subjects,
        counts = Counts(
            listingsToReview = n("listings_to_review"),
            accountsToReview = n("accounts_to_review"),
            requestsToApprove = n("requests_to_approve"),
            requestsOverdue = n("requests_overdue"),
            reappeared = n("reappeared"),
            removed = n("removed"),
            breaches = n("breaches"),
        ),
    )
}

// what each count opens, and which ones are worth an alert -----------------------------------

enum class Tile(val label: String, val path: String, val alerts: Boolean, val value: (Counts) -> Int) {
    Listings("Listings to review", "/findings?status=candidate", true, { it.listingsToReview }),
    Accounts("Accounts to review", "/exposures?status=candidate", false, { it.accountsToReview }),
    Approve("Requests to approve", "/requests?state=drafted", true, { it.requestsToApprove }),
    Overdue("Overdue", "/requests?state=overdue", true, { it.requestsOverdue }),
    Reappeared("Reappeared", "/findings?status=reappeared", true, { it.reappeared }),
    Removed("Removed", "/findings?status=removed", false, { it.removed }),
    Breaches("Breaches", "/", false, { it.breaches }),
}

/** The four counts an alert watches, in a fixed order, as stored between checks. */
fun watched(c: Counts): List<Int> = Tile.entries.filter { it.alerts }.map { it.value(c) }

data class Rise(val tile: Tile, val by: Int, val now: Int)

/**
 * Which watched counts are higher than the last values seen. Nothing on the very first check
 * ([last] is null): that one only sets the baseline, so pairing does not ring for old news.
 */
fun rises(last: List<Int>?, now: Counts): List<Rise> {
    val tiles = Tile.entries.filter { it.alerts }
    if (last == null || last.size != tiles.size) return emptyList()
    return tiles.mapIndexedNotNull { i, t ->
        val v = t.value(now)
        if (v > last[i]) Rise(t, v - last[i], v) else null
    }
}

/** The notification's title and lines for a set of rises. Counts only: no names, no sites. */
fun alertText(rises: List<Rise>): Pair<String, List<String>> {
    fun line(r: Rise) = when (r.tile) {
        Tile.Listings -> "${r.now} ${if (r.now == 1) "listing" else "listings"} to review"
        Tile.Approve -> "${r.now} ${if (r.now == 1) "request" else "requests"} to approve"
        Tile.Overdue -> "${r.now} overdue ${if (r.now == 1) "request" else "requests"}"
        Tile.Reappeared -> "${r.now} ${if (r.now == 1) "listing has" else "listings have"} reappeared"
        else -> "${r.now} ${r.tile.label.lowercase()}"
    }
    val lines = rises.map(::line)
    val title = if (lines.size == 1) lines[0].replaceFirstChar { it.uppercase() } else "New in unlist"
    return title to lines
}

/** Colour band for a score, as the computer names them: low, moderate, high, severe. */
fun bandLevel(band: String, score: Int): Int = when (band.lowercase()) {
    "low" -> 0
    "moderate" -> 1
    "high", "severe" -> 2
    else -> if (score >= 50) 2 else if (score >= 20) 1 else 0
}
