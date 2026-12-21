package dev.slice.app

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.VpnService
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.ParcelFileDescriptor
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.ServiceCompat
import androidx.core.content.ContextCompat

/**
 * Android VpnService that owns the TUN interface and runs hev-socks5-tunnel
 * (via JNI into the Rust library) against slice's local SOCKS5 listener.
 */
class SliceVpnService : VpnService() {
  enum class State {
    STOPPED,
    STARTING,
    CONNECTED,
    FAILED,
  }

  companion object {
    private const val TAG = "SliceVpn"
    private const val CHANNEL_ID = "slice-vpn"
    private const val NOTIFICATION_ID = 1001

    const val ACTION_START = "dev.slice.app.action.VPN_START"
    const val ACTION_STOP = "dev.slice.app.action.VPN_STOP"
    const val EXTRA_HOST = "host"
    const val EXTRA_PORT = "port"

    // Must stay in sync with vpn.rs::tunnel_config() and the VpnService.Builder below.
    // The VPN is IPv4-only: slice's upstream egress is IPv4 in practice, and
    // advertising IPv6 here makes apps resolve/connect to IPv6 literals that the
    // SOCKS tunnel cannot carry, instead of using IPv4 via the tunnel.
    private const val VPN_ADDRESS_V4 = "198.18.0.1"
    // Keep in sync with vpn.rs::tunnel_config() mapdns.address. hev intercepts
    // DNS sent here and answers with fake IPs (100.64.0.0/10) that it later
    // translates back into hostnames for slice, preserving domain routing rules.
    private const val MAPDNS_ADDRESS_V4 = "198.18.0.2"
    private const val MTU = 1500

    @Volatile var state: State = State.STOPPED
    @Volatile var lastError: String? = null
    @Volatile private var expectedStop: Boolean = false
    @Volatile private var instance: SliceVpnService? = null
    @Volatile private var activeHost: String? = null
    @Volatile private var activePort: Int = 0

    private val mainHandler by lazy { Handler(Looper.getMainLooper()) }

    fun start(context: Context, host: String, port: Int): Boolean {
      val current = instance
      if (current != null) {
        when (state) {
          State.CONNECTED -> {
            if (activeHost == host && activePort == port) {
              return true
            }
            lastError = "VPN is already running; disconnect first."
            return false
          }
          State.STARTING -> return true
          else -> Unit
        }
      }
      return try {
        expectedStop = false
        lastError = null
        activeHost = host
        activePort = port
        state = State.STARTING
        val intent = Intent(context, SliceVpnService::class.java).apply {
          action = ACTION_START
          putExtra(EXTRA_HOST, host)
          putExtra(EXTRA_PORT, port)
        }
        ContextCompat.startForegroundService(context, intent)
        true
      } catch (t: Throwable) {
        Log.e(TAG, "start failed", t)
        lastError = t.message ?: "Unable to start VPN service"
        state = State.FAILED
        false
      }
    }

    /** Stops the VPN as part of an app-initiated disconnect. */
    fun stop(context: Context) {
      expectedStop = true
      val current = instance
      if (current != null) {
        if (Looper.myLooper() == Looper.getMainLooper()) {
          current.shutdown(notifyRust = false)
        } else {
          mainHandler.post { instance?.shutdown(notifyRust = false) }
        }
      } else {
        try {
          context.stopService(Intent(context, SliceVpnService::class.java))
        } catch (t: Throwable) {
          Log.w(TAG, "stop failed", t)
        }
        if (state != State.FAILED) {
          state = State.STOPPED
        }
      }
    }
  }

  private var tun: ParcelFileDescriptor? = null
  private var worker: Thread? = null

  @Volatile private var shuttingDown = false

  override fun onCreate() {
    super.onCreate()
    instance = this
  }

  override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
    if (intent?.action == ACTION_STOP) {
      // User tapped Disconnect in the notification: let Rust stop the client too.
      expectedStop = false
      shutdown(notifyRust = true)
      return START_NOT_STICKY
    }

    try {
      startForegroundCompat("Connecting…")
    } catch (t: Throwable) {
      Log.e(TAG, "startForeground failed", t)
      lastError = "Unable to start VPN notification: ${t.message}"
      state = State.FAILED
      expectedStop = true
      stopSelf()
      return START_NOT_STICKY
    }

    val host = intent?.getStringExtra(EXTRA_HOST)?.takeIf { it.isNotBlank() } ?: "127.0.0.1"
    val port = intent?.getIntExtra(EXTRA_PORT, 0) ?: 0
    if (port !in 1..65535) {
      fail("Invalid local SOCKS port")
      return START_NOT_STICKY
    }

    if (tun != null) {
      // Already established: never initialize lwIP/hev-socks5-tunnel twice.
      updateNotification("Connected")
      return START_NOT_STICKY
    }

    state = State.STARTING
    lastError = null
    shuttingDown = false
    expectedStop = false
    activeHost = host
    activePort = port

    val pfd = try {
      buildTunnel()
    } catch (t: Throwable) {
      Log.e(TAG, "buildTunnel failed", t)
      fail(t.message ?: "Unable to establish VPN interface")
      return START_NOT_STICKY
    }
    if (pfd == null) {
      fail("VPN permission was denied or the interface could not be established")
      return START_NOT_STICKY
    }

    tun = pfd
    state = State.CONNECTED
    updateNotification("Connected")
    Log.i(TAG, "VPN established; forwarding to SOCKS $host:$port")

    worker = Thread({
      val rc = try {
        SliceVpnNative.start(pfd.fd, host, port)
      } catch (t: Throwable) {
        Log.e(TAG, "native tunnel crashed", t)
        -1000
      }
      Log.i(TAG, "tunnel exited rc=$rc")
      if (!shuttingDown) {
        lastError = if (rc == 0) "VPN tunnel stopped" else "VPN tunnel failed (code $rc)"
        state = State.FAILED
        expectedStop = false
        mainHandler.post {
          if (!shuttingDown) {
            shutdown(notifyRust = true)
          }
        }
      }
    }, "slice-tun2socks").also { it.start() }

    return START_NOT_STICKY
  }

  private fun fail(message: String) {
    Log.e(TAG, message)
    lastError = message
    state = State.FAILED
    expectedStop = true
    stopSelf()
  }

  private fun buildTunnel(): ParcelFileDescriptor? {
    val builder = Builder()
      .setSession("slice")
      .setMtu(MTU)
      .addAddress(VPN_ADDRESS_V4, 32)
      .addRoute("0.0.0.0", 0)
      // Mapped DNS: hev answers locally with fake IPs so slice receives
      // hostnames; real resolvers would make connections IP-literal only.
      .addDnsServer(MAPDNS_ADDRESS_V4)

    // Let the app's own sockets (slice client -> server, tun2socks -> local
    // SOCKS) bypass the TUN so they can never loop back into the tunnel.
    try {
      builder.addDisallowedApplication(packageName)
    } catch (t: Throwable) {
      Log.w(TAG, "Unable to exclude own app from VPN: ${t.message}")
    }

    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
      builder.setMetered(false)
    }
    return builder.establish()
  }

  private fun startForegroundCompat(text: String) {
    val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
      val channel = NotificationChannel(
        CHANNEL_ID,
        "slice VPN",
        NotificationManager.IMPORTANCE_LOW,
      ).apply {
        description = "slice VPN connection status"
        setShowBadge(false)
      }
      nm.createNotificationChannel(channel)
    }
    val type = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
      ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
    } else {
      0
    }
    ServiceCompat.startForeground(this, NOTIFICATION_ID, buildNotification(text), type)
  }

  private fun updateNotification(text: String) {
    try {
      val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
      nm.notify(NOTIFICATION_ID, buildNotification(text))
    } catch (t: Throwable) {
      Log.w(TAG, "notification update failed", t)
    }
  }

  private fun buildNotification(text: String): Notification {
    val piFlags = PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    val openIntent = Intent(this, MainActivity::class.java).apply {
      flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
    }
    val openPi = PendingIntent.getActivity(this, 0, openIntent, piFlags)
    val stopIntent = Intent(this, SliceVpnService::class.java).apply { action = ACTION_STOP }
    val stopPi = PendingIntent.getService(this, 1, stopIntent, piFlags)
    return NotificationCompat.Builder(this, CHANNEL_ID)
      .setSmallIcon(R.drawable.ic_vpn_notification)
      .setContentTitle("slice")
      .setContentText(text)
      .setContentIntent(openPi)
      .setOngoing(true)
      .setOnlyAlertOnce(true)
      .setCategory(NotificationCompat.CATEGORY_SERVICE)
      .setForegroundServiceBehavior(NotificationCompat.FOREGROUND_SERVICE_IMMEDIATE)
      .addAction(0, "Disconnect", stopPi)
      .build()
  }

  override fun onRevoke() {
    Log.i(TAG, "VPN revoked by system")
    expectedStop = false
    shutdown(notifyRust = true)
  }

  /**
   * App-initiated or notification disconnect. Tears down the TUN fd right away:
   * Android keeps a VPN service bound while its interface exists, so calling
   * stopService() alone leaves the service alive and onDestroy() never runs.
   */
  fun shutdown(notifyRust: Boolean) {
    if (shuttingDown) return
    shuttingDown = true
    val pfd = tun
    tun = null
    val w = worker
    worker = null
    val hadTunnel = pfd != null || w != null

    if (hadTunnel) {
      try {
        SliceVpnNative.stop()
      } catch (t: Throwable) {
        Log.w(TAG, "native stop failed", t)
      }
    }
    try {
      pfd?.close()
    } catch (_: Throwable) {
    }
    try {
      ServiceCompat.stopForeground(this, ServiceCompat.STOP_FOREGROUND_REMOVE)
    } catch (_: Throwable) {
    }

    if (hadTunnel) {
      Thread({
        if (w != null && w !== Thread.currentThread()) {
          try {
            w.join(3000)
          } catch (_: InterruptedException) {
          }
        }
        if (state != State.FAILED) {
          state = State.STOPPED
        }
        if (instance === this) {
          instance = null
        }
        Log.i(TAG, "VPN stopped")
        if (notifyRust) {
          try {
            SliceVpnNative.onStopped()
          } catch (t: Throwable) {
            Log.w(TAG, "onStopped callback failed", t)
          }
        }
      }, "slice-vpn-cleanup").start()
    } else {
      if (state != State.FAILED) {
        state = State.STOPPED
      }
      if (instance === this) {
        instance = null
      }
      if (notifyRust) {
        try {
          SliceVpnNative.onStopped()
        } catch (t: Throwable) {
          Log.w(TAG, "onStopped callback failed", t)
        }
      }
    }

    stopSelf()
  }

  override fun onDestroy() {
    if (!shuttingDown) {
      val notifyRust = !expectedStop && state != State.FAILED
      if (state == State.FAILED) {
        // Keep the failure visible to VpnPlugin; it is already handled.
        shuttingDown = true
        if (instance === this) {
          instance = null
        }
      } else {
        shutdown(notifyRust = notifyRust)
      }
    }
    super.onDestroy()
  }
}
