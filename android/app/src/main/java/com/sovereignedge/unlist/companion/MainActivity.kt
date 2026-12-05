// Copyright (c) 2026 Sovereign Edge Inc. MIT licence.
package com.sovereignedge.unlist.companion

import android.content.Intent
import android.os.Bundle
import android.view.WindowManager
import android.webkit.CookieManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import com.sovereignedge.unlist.companion.ui.AppModel
import com.sovereignedge.unlist.companion.ui.AppRoot
import com.sovereignedge.unlist.companion.ui.Screen
import com.sovereignedge.unlist.companion.ui.UnlistTheme
import kotlinx.coroutines.MainScope
import kotlinx.coroutines.cancel

class MainActivity : ComponentActivity() {
    private val scope = MainScope()
    private lateinit var model: AppModel

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        // Debug builds only, for taking screenshots of the app itself:
        //   adb shell am start -n <package>/com.sovereignedge.unlist.companion.MainActivity --ez screenshots true
        if (BuildConfig.DEBUG && intent?.hasExtra("screenshots") == true) {
            Store.setScreenshots(this, intent.getBooleanExtra("screenshots", false))
        }
        applyScreenshotRule()
        model = AppModel(applicationContext, scope)
        model.openFrom(intent?.getStringExtra(Alerts.EXTRA_PATH))
        // A dashboard that was open when the app was killed may have left its cookie behind. Not when
        // this launch goes straight to the dashboard, which is about to set that cookie itself.
        if (model.screen !is Screen.Dashboard) window.decorView.post { forgetWebCookies() }
        setContent {
            UnlistTheme {
                AppRoot(model, onScreenshots = { on -> Store.setScreenshots(this, on); applyScreenshotRule() })
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        model.openFrom(intent.getStringExtra(Alerts.EXTRA_PATH))
    }

    override fun onResume() {
        super.onResume()
        model.resumed()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }

    /** Names and addresses stay out of screenshots, screen recordings and the recents view. */
    private fun applyScreenshotRule() {
        if (Store.screenshots(this)) window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        else window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
    }
}

/** The web view holds the device token as a cookie only while the dashboard is open. */
fun forgetWebCookies() {
    try {
        CookieManager.getInstance().apply { removeAllCookies(null); flush() }
    } catch (e: Exception) {
        // no web view on this device right now; then there are no cookies either
    }
}
