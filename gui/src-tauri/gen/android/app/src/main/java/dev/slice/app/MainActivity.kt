package dev.slice.app

import android.Manifest
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import androidx.activity.SystemBarStyle
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat

class MainActivity : TauriActivity() {
  private var webView: WebView? = null

  private val notificationPermissionLauncher =
    registerForActivityResult(ActivityResultContracts.RequestPermission()) { }

  @Volatile private var insetsJson = "{\"top\":0,\"right\":0,\"bottom\":0,\"left\":0}"

  /** Lets the web UI read safe-area insets synchronously on mount. */
  inner class SafeAreaBridge {
    @JavascriptInterface
    fun getSafeInsets(): String = insetsJson
  }

  override fun onCreate(savedInstanceState: Bundle?) {
    // The UI is always dark, so force light status/navigation bar icons.
    enableEdgeToEdge(
      statusBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
      navigationBarStyle = SystemBarStyle.dark(Color.TRANSPARENT),
    )
    super.onCreate(savedInstanceState)
    // Android 13+ needs this runtime grant before the VPN foreground
    // notification (and its Disconnect action) can be shown.
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU &&
      checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED
    ) {
      notificationPermissionLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
    }
  }

  override fun onWebViewCreate(webView: WebView) {
    super.onWebViewCreate(webView)
    this.webView = webView
    webView.setBackgroundColor(Color.parseColor("#090d12"))
    webView.addJavascriptInterface(SafeAreaBridge(), "sliceAndroid")
    ViewCompat.setOnApplyWindowInsetsListener(webView) { _, windowInsets ->
      val bars = windowInsets.getInsets(
        WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
      )
      val ime = windowInsets.getInsets(WindowInsetsCompat.Type.ime())
      applySafeInsets(
        top = bars.top,
        right = bars.right,
        bottom = maxOf(bars.bottom, ime.bottom),
        left = bars.left,
      )
      windowInsets
    }
    ViewCompat.requestApplyInsets(webView)
  }

  private fun applySafeInsets(top: Int, right: Int, bottom: Int, left: Int) {
    val density = resources.displayMetrics.density.takeIf { it > 0f } ?: 1f
    val t = top / density
    val r = right / density
    val b = bottom / density
    val l = left / density
    insetsJson = "{\"top\":$t,\"right\":$r,\"bottom\":$b,\"left\":$l}"
    val js = "(function(){var s=document.documentElement.style;" +
      "s.setProperty('--safe-top','${t}px');" +
      "s.setProperty('--safe-right','${r}px');" +
      "s.setProperty('--safe-bottom','${b}px');" +
      "s.setProperty('--safe-left','${l}px');})()"
    webView?.post { webView?.evaluateJavascript(js, null) }
  }
}
