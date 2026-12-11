package com.glassremote

import android.annotation.SuppressLint
import android.app.Activity
import android.graphics.Color
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView

class MainActivity : Activity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.statusBarColor = Color.BLACK
        window.navigationBarColor = Color.BLACK
        val tv = TvClient(applicationContext)
        val web = WebView(this)
        web.setBackgroundColor(Color.BLACK)
        web.settings.javaScriptEnabled = true
        web.settings.domStorageEnabled = true
        web.addJavascriptInterface(Js(tv), "Android")
        web.loadUrl("file:///android_asset/index.html")
        setContentView(web)
    }

    class Js(private val tv: TvClient) {
        @JavascriptInterface fun state(): String = tv.state
        @JavascriptInterface fun note(): String = tv.note()
        @JavascriptInterface fun key(name: String) = tv.key(name)
        @JavascriptInterface fun setIp(ip: String) = tv.setIp(ip)
        @JavascriptInterface fun resetIp() = tv.resetIp()
        @JavascriptInterface fun pairStart() = tv.pairStart()
        @JavascriptInterface fun pairCode(code: String) = tv.pairCode(code)
    }
}
