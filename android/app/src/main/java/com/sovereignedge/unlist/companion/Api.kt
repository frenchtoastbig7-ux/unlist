// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion

import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URL

class ApiError(val kind: Kind, message: String) : Exception(message) {
    enum class Kind { Unreachable, NotUnlist, Refused, NotPaired }
}

/**
 * The three calls the app makes itself, all to the one paired origin (docs/companion-api.md).
 * Everything else is the dashboard in the web view. Blocking; call from a background thread.
 * Redirects are never followed, so a request cannot be carried to another host.
 */
class UnlistApi(private val origin: String) {

    /** `GET /pair`: is this address really an unlist? Returns its version. */
    fun probe(): String {
        val (code, body) = request("GET", "/pair")
        val o = json(body)
        if (code != 200 || o?.optString("app") != "unlist") throw notUnlist()
        return o.optString("version")
    }

    /** `POST /pair`: trades the code shown on the computer for this device's token. */
    fun pair(code: String, name: String): String {
        val sent = JSONObject().put("code", formatCode(normaliseCode(code))).put("name", name).toString()
        val (status, body) = request("POST", "/pair", body = sent)
        val o = json(body)
        if (status == 403) {
            throw ApiError(ApiError.Kind.Refused, o?.optString("error")?.takeIf { it.isNotBlank() } ?: "That code did not work.")
        }
        val token = o?.optString("token").orEmpty()
        if (status != 200 || token.isBlank()) throw notUnlist()
        return token
    }

    /** `GET /api/summary`. [ApiError.Kind.NotPaired] means the device was removed on the computer. */
    fun summary(token: String): Summary {
        val (status, body) = request("GET", "/api/summary", token = token)
        if (status == 401) throw ApiError(ApiError.Kind.NotPaired, REMOVED)
        if (status != 200) throw notUnlist()
        return try { parseSummary(body) } catch (e: NotUnlist) { throw notUnlist() }
    }

    private fun request(method: String, path: String, token: String? = null, body: String? = null): Pair<Int, String> {
        val conn = URL(origin + path).openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = 10_000
            conn.readTimeout = 20_000
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            conn.setRequestProperty("Accept", "application/json")
            if (token != null) conn.setRequestProperty("Authorization", "Bearer $token")
            if (body != null) {
                conn.doOutput = true
                conn.setRequestProperty("Content-Type", "application/json")
                conn.outputStream.use { it.write(body.toByteArray()) }
            }
            val status = conn.responseCode
            val stream = if (status >= 400) conn.errorStream else conn.inputStream
            return status to (stream?.use(::readCapped) ?: "")
        } catch (e: IOException) {
            throw ApiError(ApiError.Kind.Unreachable, unreachable(origin))
        } catch (e: SecurityException) {
            throw ApiError(ApiError.Kind.Unreachable, unreachable(origin))
        } finally {
            conn.disconnect()
        }
    }

    private fun readCapped(stream: InputStream): String {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(8192)
        while (out.size() < MAX_BODY) {
            val n = stream.read(buf)
            if (n < 0) break
            out.write(buf, 0, n)
        }
        return String(out.toByteArray(), Charsets.UTF_8)
    }

    private fun json(text: String): JSONObject? = try { JSONObject(text) } catch (e: Exception) { null }

    private fun notUnlist() = ApiError(
        ApiError.Kind.NotUnlist,
        "${hostOf(origin)} answered, but not as unlist. Check the address: it is the one shown on the computer under Settings, Remote access.",
    )

    companion object {
        private const val MAX_BODY = 256 * 1024

        const val REMOVED = "This phone was removed from unlist on the computer, so it has been unpaired here too. " +
            "To use it again, make a new pairing code on the computer."

        fun unreachable(origin: String) = "No answer from ${hostOf(origin)}. unlist runs on your own computer, " +
            "so it only answers while it is open there. Check that unlist is open on the computer and that " +
            "Tailscale is connected on both the computer and this phone."
    }
}
