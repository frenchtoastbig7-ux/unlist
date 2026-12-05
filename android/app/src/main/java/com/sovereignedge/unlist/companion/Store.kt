// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * What this phone remembers: which computer it is paired with, the device token, the alert
 * settings and the last four counts. Nothing from the dashboard itself is kept.
 *
 * The token is the device's only credential. It is stored encrypted with an AES-256-GCM key
 * that lives in the Android Keystore and never leaves it; the preferences file holds only the
 * ciphertext. The app is excluded from backups, so neither travels to another device.
 */
object Store {
    private const val KEY_ALIAS = "unlist_device_token"
    private fun p(ctx: Context) = ctx.getSharedPreferences("companion", Context.MODE_PRIVATE)

    fun origin(ctx: Context): String = p(ctx).getString("origin", "") ?: ""
    fun deviceName(ctx: Context): String = p(ctx).getString("device", "") ?: ""
    fun paired(ctx: Context): Boolean = origin(ctx).isNotEmpty() && p(ctx).contains("token")

    /** Why the app is back on the Connect screen, shown once there. */
    fun notice(ctx: Context): String = p(ctx).getString("notice", "") ?: ""
    fun setNotice(ctx: Context, text: String) = p(ctx).edit().putString("notice", text).apply()

    fun alerts(ctx: Context) = p(ctx).getBoolean("alerts", true)
    fun setAlerts(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("alerts", on).apply()
    fun intervalMinutes(ctx: Context) = p(ctx).getInt("interval", 15)
    fun setIntervalMinutes(ctx: Context, minutes: Int) = p(ctx).edit().putInt("interval", minutes).apply()
    fun alertsOffered(ctx: Context) = p(ctx).getBoolean("alertsOffered", false)
    fun setAlertsOffered(ctx: Context) = p(ctx).edit().putBoolean("alertsOffered", true).apply()

    /** The watched counts as last seen, on screen or by the background check. Null before the first. */
    fun lastCounts(ctx: Context): List<Int>? =
        p(ctx).getString("last", null)?.split(',')?.mapNotNull { it.toIntOrNull() }?.takeIf { it.isNotEmpty() }
    fun setLastCounts(ctx: Context, counts: List<Int>) = p(ctx).edit().putString("last", counts.joinToString(",")).apply()
    fun lastCheck(ctx: Context): Long = p(ctx).getLong("lastCheck", 0)
    fun setLastCheck(ctx: Context, at: Long) = p(ctx).edit().putLong("lastCheck", at).apply()

    /** Debug builds only: lets screenshots through. Release builds ignore it. */
    fun screenshots(ctx: Context) = BuildConfig.DEBUG && p(ctx).getBoolean("screenshots", false)
    fun setScreenshots(ctx: Context, on: Boolean) = p(ctx).edit().putBoolean("screenshots", on).apply()

    fun savePairing(ctx: Context, origin: String, device: String, token: String) {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key()) }
        val sealed = cipher.iv + cipher.doFinal(token.toByteArray())
        p(ctx).edit()
            .putString("origin", origin).putString("device", device)
            .putString("token", Base64.encodeToString(sealed, Base64.NO_WRAP))
            .remove("last").remove("notice").remove("lastCheck")
            .commit()
    }

    /** The device token, or null when this phone is not paired or the key is gone. */
    fun token(ctx: Context): String? {
        val sealed = p(ctx).getString("token", null) ?: return null
        return try {
            val raw = Base64.decode(sealed, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, raw, 0, 12))
            String(cipher.doFinal(raw, 12, raw.size - 12))
        } catch (e: Exception) {
            null
        }
    }

    /** Forgets the token and its key. The address stays, to make pairing again one step shorter. */
    fun forget(ctx: Context, notice: String = "") {
        p(ctx).edit().remove("token").remove("last").remove("lastCheck").putString("notice", notice).commit()
        try {
            KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(KEY_ALIAS)
        } catch (e: Exception) {
            // the ciphertext is already gone; a key that will not delete protects nothing
        }
    }

    private fun key(): SecretKey {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        (ks.getKey(KEY_ALIAS, null) as? SecretKey)?.let { return it }
        val spec = KeyGenParameterSpec.Builder(KEY_ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        return KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore").apply { init(spec) }.generateKey()
    }
}
