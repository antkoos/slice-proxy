package dev.slice.app

import android.app.Activity
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin
import java.util.concurrent.Executors

@InvokeArg
class VpnStartArgs {
  lateinit var host: String
  var port: Int = 0
}

/**
 * Tauri plugin backing the Android VPN. Rust calls start/stop through
 * PluginHandle::run_mobile_plugin, which routes to the @Command methods below.
 */
@TauriPlugin
class VpnPlugin(private val activity: Activity) : Plugin(activity) {
  private val main = Handler(Looper.getMainLooper())
  private val waiters = Executors.newCachedThreadPool()

  @Command
  fun start(invoke: Invoke) {
    main.post {
      try {
        val args = invoke.parseArgs(VpnStartArgs::class.java)
        if (args.host.isBlank() || args.port !in 1..65535) {
          invoke.reject("Invalid local SOCKS address \"${args.host}:${args.port}\".")
          return@post
        }
        val consent = VpnService.prepare(activity)
        if (consent != null) {
          startActivityForResult(invoke, consent, "onVpnConsent")
        } else {
          launch(invoke, args.host, args.port)
        }
      } catch (t: Throwable) {
        invoke.reject(t.message ?: "Unable to prepare VPN")
      }
    }
  }

  @ActivityCallback
  fun onVpnConsent(invoke: Invoke, result: ActivityResult) {
    if (result.resultCode != Activity.RESULT_OK) {
      invoke.reject("VPN permission was not granted.")
      return
    }
    try {
      val args = invoke.parseArgs(VpnStartArgs::class.java)
      launch(invoke, args.host, args.port)
    } catch (t: Throwable) {
      invoke.reject(t.message ?: "Unable to start VPN")
    }
  }

  private fun launch(invoke: Invoke, host: String, port: Int) {
    val context = activity.applicationContext
    if (!SliceVpnService.start(context, host, port)) {
      invoke.reject(SliceVpnService.lastError ?: "Unable to start VPN service.")
      return
    }
    waiters.execute {
      val deadline = System.currentTimeMillis() + 8000
      while (System.currentTimeMillis() < deadline) {
        when (SliceVpnService.state) {
          SliceVpnService.State.CONNECTED -> {
            main.post { resolveStatus(invoke, true) }
            return@execute
          }
          SliceVpnService.State.FAILED -> {
            val message = SliceVpnService.lastError ?: "VPN failed to start."
            SliceVpnService.stop(context)
            main.post { invoke.reject(message) }
            return@execute
          }
          SliceVpnService.State.STOPPED -> {
            SliceVpnService.stop(context)
            main.post { invoke.reject("VPN service stopped before connecting.") }
            return@execute
          }
          SliceVpnService.State.STARTING -> Thread.sleep(40)
        }
      }
      SliceVpnService.stop(context)
      main.post { invoke.reject("Timed out waiting for the VPN to start.") }
    }
  }

  @Command
  fun stop(invoke: Invoke) {
    main.post {
      try {
        val context = activity.applicationContext
        SliceVpnService.stop(context)
        waiters.execute {
          val deadline = System.currentTimeMillis() + 5000
          while (System.currentTimeMillis() < deadline) {
            val state = SliceVpnService.state
            if (state == SliceVpnService.State.STOPPED || state == SliceVpnService.State.FAILED) {
              break
            }
            Thread.sleep(30)
          }
          main.post { resolveStatus(invoke, false) }
        }
      } catch (t: Throwable) {
        invoke.reject(t.message ?: "Unable to stop VPN")
      }
    }
  }

  @Command
  fun status(invoke: Invoke) {
    main.post {
      resolveStatus(invoke, SliceVpnService.state == SliceVpnService.State.CONNECTED)
    }
  }

  private fun resolveStatus(invoke: Invoke, running: Boolean) {
    val result = JSObject()
    result.put("running", running)
    SliceVpnService.lastError?.let { result.put("error", it) }
    invoke.resolve(result)
  }
}
