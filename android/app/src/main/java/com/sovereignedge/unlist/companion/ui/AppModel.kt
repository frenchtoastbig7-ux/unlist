// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import android.content.Context
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import com.sovereignedge.unlist.companion.Alerts
import com.sovereignedge.unlist.companion.ApiError
import com.sovereignedge.unlist.companion.BuildConfig
import com.sovereignedge.unlist.companion.DEBUG_CLEARTEXT_HOSTS
import com.sovereignedge.unlist.companion.PollJob
import com.sovereignedge.unlist.companion.Store
import com.sovereignedge.unlist.companion.Summary
import com.sovereignedge.unlist.companion.UnlistApi
import com.sovereignedge.unlist.companion.forgetWebCookies
import com.sovereignedge.unlist.companion.hostOf
import com.sovereignedge.unlist.companion.normaliseAddress
import com.sovereignedge.unlist.companion.normaliseCode
import com.sovereignedge.unlist.companion.safePath
import com.sovereignedge.unlist.companion.CODE_LENGTH
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

sealed interface Screen {
    data object Connect : Screen
    data object Home : Screen
    data class Dashboard(val path: String) : Screen
    data object Settings : Screen
}

/** Screen state and every call to the computer. One per activity. */
class AppModel(private val ctx: Context, private val scope: CoroutineScope) {
    var origin by mutableStateOf(Store.origin(ctx))
        private set
    var device by mutableStateOf(Store.deviceName(ctx))
        private set
    var screen by mutableStateOf<Screen>(Screen.Connect)
        private set
    /** Why the app is on Connect again (removed on the computer, or unpaired here). */
    var notice by mutableStateOf(Store.notice(ctx))
        private set

    // Connect
    var found by mutableStateOf<String?>(null) // the origin that answered as unlist; step two when set
        private set
    var foundVersion by mutableStateOf("")
        private set
    var busy by mutableStateOf(false)
        private set
    var connectError by mutableStateOf<String?>(null)
        private set

    // Home
    var summary by mutableStateOf<Summary?>(null)
        private set
    var loading by mutableStateOf(false)
        private set
    var homeError by mutableStateOf<String?>(null)
        private set
    var updatedAt by mutableLongStateOf(0L)
        private set

    // Settings
    var alerts by mutableStateOf(Store.alerts(ctx))
        private set
    var interval by mutableIntStateOf(Store.intervalMinutes(ctx))
        private set
    var alertsOffered by mutableStateOf(Store.alertsOffered(ctx))
        private set
    var notificationsAllowed by mutableStateOf(Alerts.allowed(ctx))
        private set
    var screenshots by mutableStateOf(Store.screenshots(ctx))

    val host get() = hostOf(origin)
    val lastCheck get() = Store.lastCheck(ctx)

    init {
        when {
            Store.paired(ctx) && Store.token(ctx) != null -> screen = Screen.Home
            Store.paired(ctx) -> {
                Store.forget(ctx)
                toConnect("This phone's pairing could not be read any more. Pair it again with a new code from the computer.")
            }
        }
    }

    // Connect ---------------------------------------------------------------------------------

    fun checkAddress(input: String) {
        val address = normaliseAddress(input, if (BuildConfig.DEBUG) DEBUG_CLEARTEXT_HOSTS else emptySet())
        if (address == null) {
            connectError = "That does not look like an address. It is your computer's Tailscale name, like my-mac.example-tailnet.ts.net."
            return
        }
        if (busy) return
        busy = true
        connectError = null
        scope.launch {
            try {
                foundVersion = withContext(Dispatchers.IO) { UnlistApi(address).probe() }
                found = address
            } catch (e: ApiError) {
                connectError = e.message
            }
            busy = false
        }
    }

    fun changeAddress() {
        found = null
        connectError = null
    }

    fun pair(code: String, name: String) {
        val address = found ?: return
        if (normaliseCode(code).length != CODE_LENGTH) {
            connectError = "The code is eight letters and digits, shown on the computer as XXXX-XXXX."
            return
        }
        if (busy) return
        busy = true
        connectError = null
        val deviceName = name.trim().take(60).ifBlank { "Android phone" }
        scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    Store.savePairing(ctx, address, deviceName, UnlistApi(address).pair(code, deviceName))
                }
                origin = address
                device = deviceName
                notice = ""
                found = null
                summary = null
                homeError = null
                screen = Screen.Home
                PollJob.schedule(ctx) // now, not at the next app start: there was nothing to schedule before
                refresh()
            } catch (e: ApiError) {
                connectError = e.message
            } catch (e: Exception) {
                connectError = "Paired, but this phone could not store the pairing safely (${e.javaClass.simpleName}). Remove the device on the computer and try again."
            }
            busy = false
        }
    }

    // Home ------------------------------------------------------------------------------------

    fun refresh() {
        if (loading || screen == Screen.Connect) return
        val token = Store.token(ctx) ?: return toConnect(Store.notice(ctx).ifBlank { UnlistApi.REMOVED })
        loading = true
        scope.launch {
            try {
                val s = withContext(Dispatchers.IO) { UnlistApi(origin).summary(token) }
                summary = s
                homeError = null
                updatedAt = System.currentTimeMillis()
                Alerts.seen(ctx, s, notify = false) // what is on screen counts as seen
                Alerts.clear(ctx)
            } catch (e: ApiError) {
                if (e.kind == ApiError.Kind.NotPaired) removed() else homeError = e.message
            }
            loading = false
        }
    }

    /** The activity came to the front: the background check may have unpaired, or there is news. */
    fun resumed() {
        notificationsAllowed = Alerts.allowed(ctx)
        if (screen == Screen.Connect) return
        if (!Store.paired(ctx)) return toConnect(Store.notice(ctx))
        if (screen == Screen.Home) refresh()
    }

    /** From a notification: straight to the page it was about. */
    fun openFrom(path: String?) {
        if (path != null && screen != Screen.Connect) screen = Screen.Dashboard(safePath(path))
    }

    fun open(path: String) { screen = Screen.Dashboard(safePath(path)) }
    fun settings() { screen = Screen.Settings }
    fun home() {
        screen = Screen.Home
        refresh()
    }

    // Pairing ends ----------------------------------------------------------------------------

    /** The computer answered 401: this device was removed there. */
    fun removed() {
        Store.forget(ctx, UnlistApi.REMOVED)
        toConnect(UnlistApi.REMOVED)
    }

    /**
     * The dashboard was sent to the pairing page. Ask the computer directly before unpairing,
     * so a cookie the web view lost does not throw away a pairing that still works.
     */
    fun dashboardRefused(stillPaired: (String) -> Unit) {
        val token = Store.token(ctx) ?: return removed()
        scope.launch {
            try {
                withContext(Dispatchers.IO) { UnlistApi(origin).summary(token) }
                stillPaired("The dashboard did not accept this phone's pairing, though the computer still knows it. Try again.")
            } catch (e: ApiError) {
                if (e.kind == ApiError.Kind.NotPaired) removed() else stillPaired(e.message ?: UnlistApi.unreachable(origin))
            }
        }
    }

    fun unpair() {
        val name = device
        Store.forget(ctx)
        toConnect("Unpaired: the token is deleted from this phone. Also remove “$name” on the computer under Settings, Paired devices, so it is forgotten there too.")
    }

    private fun toConnect(why: String) {
        Store.setNotice(ctx, why)
        notice = why
        summary = null
        homeError = null
        found = null
        connectError = null
        screen = Screen.Connect
        PollJob.schedule(ctx) // cancels the background check
        Alerts.clear(ctx)
        forgetWebCookies()
    }

    // Alerts ----------------------------------------------------------------------------------

    fun setAlertsOn(on: Boolean) {
        Store.setAlerts(ctx, on)
        Store.setAlertsOffered(ctx)
        alerts = on
        alertsOffered = true
        notificationsAllowed = Alerts.allowed(ctx)
        PollJob.schedule(ctx)
    }

    fun chooseInterval(minutes: Int) {
        Store.setIntervalMinutes(ctx, minutes)
        interval = minutes
        PollJob.schedule(ctx)
    }
}
