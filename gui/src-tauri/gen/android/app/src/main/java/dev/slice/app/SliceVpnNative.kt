package dev.slice.app

/** JNI bridge to the Rust side of slice (src-tauri/src/vpn.rs). */
object SliceVpnNative {
  init {
    System.loadLibrary("slice_gui_lib")
  }

  /** Runs hev-socks5-tunnel on [fd] until stopped; blocks the calling thread. */
  external fun start(fd: Int, host: String, port: Int): Int

  /** Asks the tunnel loop to exit. */
  external fun stop()

  /** Lets the Rust runtime stop the slice SOCKS client after an unexpected VPN stop. */
  external fun onStopped()
}
