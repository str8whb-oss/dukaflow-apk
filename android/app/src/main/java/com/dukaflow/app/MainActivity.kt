package com.dukaflow.app

import android.os.Bundle
import android.webkit.WebView
import android.webkit.WebViewClient
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        try {
            val webView = WebView(this)
            setContentView(webView)
            webView.settings.javaScriptEnabled = true
            webView.settings.domStorageEnabled = true
            webView.webViewClient = WebViewClient()
            webView.loadUrl(getString(R.string.start_url))
        } catch (e: Exception) {
            android.util.Log.e("DukaFlow", "Failed to start WebView", e)
            finish()
        }
    }
}
