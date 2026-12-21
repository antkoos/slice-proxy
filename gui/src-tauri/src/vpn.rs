use serde::Deserialize;

/// Split the local SOCKS listen address into the endpoint tun2socks should
/// connect to. Wildcard binds are reached over loopback.
#[allow(dead_code)]
pub fn local_socks_endpoint(listen: &str) -> Result<(String, u16), String> {
    use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
    let listen = listen.trim();
    let addr: SocketAddr = match listen.parse::<SocketAddr>() {
        Ok(addr) => addr,
        Err(_) => listen
            .to_socket_addrs()
            .ok()
            .and_then(|mut addrs| addrs.next())
            .ok_or_else(|| format!("Invalid listen address {listen:?}"))?,
    };
    let host = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => "127.0.0.1".to_string(),
        IpAddr::V6(ip) if ip.is_unspecified() => "::1".to_string(),
        ip => ip.to_string(),
    };
    Ok((host, addr.port()))
}

#[derive(Debug, Deserialize)]
#[allow(dead_code)]
pub struct VpnStatus {
    #[serde(default)]
    pub running: bool,
    #[serde(default)]
    pub error: Option<String>,
}

#[cfg(target_os = "android")]
mod android {
    use super::*;
    use std::ffi::c_int;
    use std::os::raw::c_uint;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    /// hev-socks5-tunnel keeps process-global lwIP state and aborts if it is
    /// initialized twice, so only one tunnel thread may run at a time.
    static TUNNEL_RUNNING: AtomicBool = AtomicBool::new(false);

    use jni::objects::{JObject, JString};
    use jni::sys::jint;
    use jni::JNIEnv;
    use serde::Serialize;
    use tauri::plugin::{Builder, PluginHandle, TauriPlugin};
    use tauri::{AppHandle, Manager, Runtime};

    pub struct VpnPlugin<R: Runtime>(Arc<PluginHandle<R>>);

    #[derive(Serialize)]
    struct StartPayload<'a> {
        host: &'a str,
        port: u16,
    }

    pub fn plugin<R: Runtime>() -> TauriPlugin<R> {
        Builder::new("slice-vpn")
            .setup(|app, api| {
                let handle = api.register_android_plugin("dev.slice.app", "VpnPlugin")?;
                app.manage(VpnPlugin(Arc::new(handle)));
                Ok(())
            })
            .build()
    }

    pub async fn start<R: Runtime>(
        app: &AppHandle<R>,
        host: String,
        port: u16,
    ) -> Result<(), String> {
        let handle = app.state::<VpnPlugin<R>>().0.clone();
        tauri::async_runtime::spawn_blocking(move || {
            handle
                .run_mobile_plugin::<VpnStatus>("start", StartPayload { host: &host, port })
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("VPN task failed: {e}"))?
    }

    pub async fn stop<R: Runtime>(app: &AppHandle<R>) -> Result<(), String> {
        let handle = app.state::<VpnPlugin<R>>().0.clone();
        tauri::async_runtime::spawn_blocking(move || {
            handle
                .run_mobile_plugin::<VpnStatus>("stop", serde_json::json!({}))
                .map(|_| ())
                .map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| format!("VPN task failed: {e}"))?
    }

    unsafe extern "C" {
        fn hev_socks5_tunnel_main_from_str(
            config_str: *const u8,
            config_len: c_uint,
            tun_fd: c_int,
        ) -> c_int;
        fn hev_socks5_tunnel_quit();
    }

    fn tunnel_config(host: &str, port: u16) -> String {
        // Keep tunnel/mapdns addresses in sync with SliceVpnService.buildTunnel().
        // IPv4-only for the same reason as the Kotlin builder.
        // mapdns makes hev answer A queries with fake IPs from 100.64.0.0/10 and
        // translate connections back to hostnames before SOCKS5, so slice's
        // domain routing rules work on Android instead of seeing IP literals.
        format!(
            "tunnel:\n  name: tun0\n  mtu: 1500\n  multi-queue: false\n  ipv4: 198.18.0.1\n  icmp: 'off'\nsocks5:\n  port: {port}\n  address: '{host}'\n  udp: 'udp'\nmapdns:\n  address: 198.18.0.2\n  port: 53\n  network: 100.64.0.0\n  netmask: 255.192.0.0\n  cache-size: 65536\nmisc:\n  log-level: warn\n"
        )
    }

    /// Called from SliceVpnService's worker thread once the Android TUN fd is
    /// established. Blocks until the tunnel exits (hev_socks5_tunnel_quit()).
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_slice_app_SliceVpnNative_start<'local>(
        mut env: JNIEnv<'local>,
        _this: JObject<'local>,
        tun_fd: jint,
        host: JString<'local>,
        port: jint,
    ) -> jint {
        let host: String = match env.get_string(&host) {
            Ok(s) => s.into(),
            Err(_) => return -1,
        };
        if !(1..=65535).contains(&port) {
            return -2;
        }
        if TUNNEL_RUNNING
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return -4;
        }
        let config = tunnel_config(&host, port as u16);
        let ptr = config.as_ptr();
        let len = config.len() as c_uint;
        let result = std::panic::catch_unwind(|| unsafe {
            hev_socks5_tunnel_main_from_str(ptr, len, tun_fd)
        });
        TUNNEL_RUNNING.store(false, Ordering::SeqCst);
        match result {
            Ok(rc) => rc as jint,
            Err(_) => -3,
        }
    }

    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_slice_app_SliceVpnNative_stop<'local>(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
    ) {
        unsafe { hev_socks5_tunnel_quit() };
    }

    /// Called by Kotlin when the VPN was stopped outside the app's own
    /// stop command (system revoke, notification action, tunnel failure).
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_dev_slice_app_SliceVpnNative_onStopped<'local>(
        _env: JNIEnv<'local>,
        _this: JObject<'local>,
    ) {
        crate::runtime::stop_global_runtime();
    }
}

#[cfg(not(target_os = "android"))]
mod desktop {
    use super::*;
    use tauri::plugin::{Builder, TauriPlugin};
    use tauri::{AppHandle, Runtime};

    pub fn plugin<R: Runtime>() -> TauriPlugin<R> {
        Builder::new("slice-vpn").build()
    }

    pub async fn start<R: Runtime>(
        _app: &AppHandle<R>,
        _host: String,
        _port: u16,
    ) -> Result<(), String> {
        Ok(())
    }

    pub async fn stop<R: Runtime>(_app: &AppHandle<R>) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(target_os = "android")]
pub use android::{plugin, start, stop};
#[cfg(not(target_os = "android"))]
pub use desktop::{plugin, start, stop};
