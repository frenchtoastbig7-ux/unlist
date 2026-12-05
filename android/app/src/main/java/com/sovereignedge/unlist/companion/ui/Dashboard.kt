// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion.ui

import android.annotation.SuppressLint
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.net.Uri
import android.net.http.SslError
import android.util.Log
import android.webkit.CookieManager
import android.webkit.RenderProcessGoneDetail
import android.webkit.SslErrorHandler
import android.webkit.WebChromeClient
import android.webkit.WebResourceError
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import com.sovereignedge.unlist.companion.BuildConfig
import com.sovereignedge.unlist.companion.R
import com.sovereignedge.unlist.companion.Store
import com.sovereignedge.unlist.companion.UnlistApi
import com.sovereignedge.unlist.companion.forgetWebCookies
import com.sovereignedge.unlist.companion.originOf
import com.sovereignedge.unlist.companion.pathOf
import com.sovereignedge.unlist.companion.sameOrigin
import java.io.ByteArrayInputStream

/**
 * The owner's dashboard in a web view that can show the paired computer and nothing else:
 * links to other sites leave for the phone's browser, and requests to other hosts are refused.
 */
@Composable
fun DashboardScreen(model: AppModel, path: String) {
    val ctx = LocalContext.current
    val origin = model.origin
    var url by remember { mutableStateOf(origin + path) } // where Retry goes back to
    var problem by remember { mutableStateOf<Problem?>(null) }
    var progress by remember { mutableIntStateOf(0) }
    var attempt by remember { mutableIntStateOf(0) }
    var web by remember { mutableStateOf<WebView?>(null) }
    val token = remember(attempt) { Store.token(ctx) }
    if (token == null) {
        LaunchedEffect(Unit) { model.removed() }
        return
    }
    val retry: () -> Unit = { problem = null; attempt++ }

    BackHandler {
        val w = web
        if (problem == null && w != null && w.canGoBack()) w.goBack() else model.home()
    }

    Column(Modifier.fillMaxSize()) {
        Row(Modifier.fillMaxWidth().height(52.dp), verticalAlignment = Alignment.CenterVertically) {
            IconButton(onClick = model::home) { Icon(painterResource(R.drawable.ic_close), contentDescription = "Back to the summary") }
            Column(Modifier.weight(1f)) {
                Text("Dashboard", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Text(model.host, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            IconButton(onClick = { if (problem != null) retry() else web?.reload() }) {
                Icon(painterResource(R.drawable.ic_refresh), contentDescription = "Reload")
            }
        }
        if (problem == null && progress in 1..99) {
            LinearProgressIndicator(progress = { progress / 100f }, modifier = Modifier.fillMaxWidth().height(2.dp))
        }

        val shown = problem
        if (shown != null) {
            Column(Modifier.fillMaxSize().padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Text(shown.title, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                if (shown.body.isNotEmpty()) Text(shown.body, style = MaterialTheme.typography.bodyMedium)
                if (shown.canRetry) BigButton("Retry", onClick = retry)
            }
        } else {
            key(attempt) {
                AndroidView(
                    modifier = Modifier.fillMaxSize(),
                    factory = {
                        val events = object : Events {
                            override fun progress(percent: Int) { progress = percent }
                            override fun at(current: String) { url = current }
                            override fun fail(message: String) { problem = Problem("Your computer is not answering", message) }
                            override fun refused() {
                                problem = Problem("Checking this phone's pairing…", "", canRetry = false)
                                model.dashboardRefused { problem = Problem("The dashboard did not open", it) }
                            }
                        }
                        dashboardView(ctx, origin, events).also { w ->
                            web = w
                            val secure = if (origin.startsWith("https://")) "; Secure" else ""
                            val cookie = "unlist_device=$token; Path=/; HttpOnly; SameSite=Lax$secure"
                            CookieManager.getInstance().setCookie(origin, cookie) { if (web === w) w.loadUrl(url) }
                        }
                    },
                    onRelease = { w ->
                        web = null
                        w.stopLoading()
                        w.clearCache(true) // no page of the owner's data stays on the phone
                        w.destroy()
                        forgetWebCookies() // the token lives in the web view only while the dashboard is open
                    },
                )
            }
        }
    }
}

private data class Problem(val title: String, val body: String, val canRetry: Boolean = true)

private interface Events {
    fun progress(percent: Int)
    fun at(current: String)
    fun fail(message: String)
    fun refused()
}

@SuppressLint("SetJavaScriptEnabled") // the dashboard's own small inline scripts; no JavaScript interface is ever added
private fun dashboardView(ctx: Context, origin: String, events: Events): WebView {
    val view = WebView(ctx)
    view.settings.apply {
        javaScriptEnabled = true
        allowFileAccess = false
        allowContentAccess = false
        mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        safeBrowsingEnabled = false // it would send what is browsed to Google; this view only ever shows the owner's computer
        setGeolocationEnabled(false)
        setSupportMultipleWindows(false) // target=_blank links come through shouldOverrideUrlLoading like any other
        javaScriptCanOpenWindowsAutomatically = false
        cacheMode = WebSettings.LOAD_NO_CACHE
    }
    CookieManager.getInstance().apply {
        setAcceptCookie(true)
        setAcceptThirdPartyCookies(view, false)
    }
    view.webChromeClient = object : WebChromeClient() {
        override fun onProgressChanged(v: WebView, newProgress: Int) = events.progress(newProgress)
    }
    view.webViewClient = object : WebViewClient() {
        private var refused = false

        private fun pairingPage(url: String) = sameOrigin(origin, url) && pathOf(url) == "/pair"

        private fun refuse() {
            if (refused) return
            refused = true
            view.stopLoading()
            events.refused()
        }

        override fun shouldOverrideUrlLoading(v: WebView, request: WebResourceRequest): Boolean {
            val url = request.url.toString()
            if (sameOrigin(origin, url)) {
                // a paired device is never sent to the pairing page; being sent there means it was removed
                if (request.isForMainFrame && pairingPage(url)) { refuse(); return true }
                return false
            }
            if (request.isForMainFrame) openOutside(ctx, request.url)
            return true
        }

        /** The backstop for whatever does not pass through shouldOverrideUrlLoading: no other host is ever fetched. */
        override fun shouldInterceptRequest(v: WebView, request: WebResourceRequest): WebResourceResponse? {
            val scheme = request.url.scheme
            if (scheme == "data" || scheme == "blob" || scheme == "about" || sameOrigin(origin, request.url.toString())) return null
            return WebResourceResponse("text/plain", "utf-8", 403, "Not the paired computer", emptyMap(), ByteArrayInputStream(ByteArray(0)))
        }

        override fun onPageStarted(v: WebView, url: String, favicon: Bitmap?) {
            if (pairingPage(url)) refuse() else if (sameOrigin(origin, url)) events.at(url)
        }

        override fun onReceivedError(v: WebView, request: WebResourceRequest, error: WebResourceError) {
            if (request.isForMainFrame && !refused) events.fail(UnlistApi.unreachable(origin))
        }

        override fun onReceivedHttpError(v: WebView, request: WebResourceRequest, response: WebResourceResponse) {
            if (!request.isForMainFrame) return
            when (response.statusCode) {
                401 -> refuse()
                502, 503, 504 -> events.fail(UnlistApi.unreachable(origin)) // the private link is up but unlist behind it is not
            }
        }

        override fun onReceivedSslError(v: WebView, handler: SslErrorHandler, error: SslError) {
            handler.cancel()
            events.fail("The secure connection to ${originOf(error.url)?.substringAfter("://") ?: "the computer"} could not be verified, so nothing was loaded.")
        }

        override fun onRenderProcessGone(v: WebView, detail: RenderProcessGoneDetail): Boolean {
            events.fail("The page stopped unexpectedly.")
            return true
        }
    }
    return view
}

/** A link to another site (a broker, a breach page) opens in the phone's own browser. */
private fun openOutside(ctx: Context, uri: Uri) {
    if (uri.scheme !in setOf("https", "http", "mailto", "tel")) return
    if (BuildConfig.DEBUG) Log.d("unlist", "outside link handed to the system: ${uri.scheme}://${uri.host ?: ""}")
    try {
        ctx.startActivity(Intent(Intent.ACTION_VIEW, uri).addCategory(Intent.CATEGORY_BROWSABLE).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    } catch (e: ActivityNotFoundException) {
        Toast.makeText(ctx, "No app on this phone can open that link.", Toast.LENGTH_LONG).show()
    }
}
