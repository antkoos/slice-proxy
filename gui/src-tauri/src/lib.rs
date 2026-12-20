mod config_api;
mod runtime;
mod vpn;

use std::sync::Arc;

use config_api::{AppConfig, GuiSettings, ServerEntry};
use runtime::{Runtime, RuntimeStatus};
use tauri::Manager;

#[tauri::command]
fn list_servers() -> Vec<ServerEntry> {
    config_api::list_servers()
}

#[tauri::command]
fn save_server(
    name: String,
    original_name: Option<String>,
    config: AppConfig,
) -> Result<ServerEntry, String> {
    config_api::save_server(name, original_name, config)
}

#[tauri::command]
fn load_settings() -> GuiSettings {
    config_api::load_settings()
}

#[tauri::command]
fn save_settings(settings: GuiSettings) -> Result<GuiSettings, String> {
    config_api::save_settings(settings)
}

#[tauri::command]
fn ping_server(name: String, domain: String) -> Result<u64, String> {
    let path = config_api::server_file_path(&name)?;
    runtime::ping_server(&path, &domain)
}

#[tauri::command]
async fn start_proxy(
    app: tauri::AppHandle,
    runtime: tauri::State<'_, Arc<Runtime>>,
    path: String,
) -> Result<RuntimeStatus, String> {
    let runtime = runtime.inner().clone();
    let start_runtime = runtime.clone();
    let status = tauri::async_runtime::spawn_blocking(move || start_runtime.start(&path))
        .await
        .map_err(|e| format!("start task failed: {e}"))??;

    #[cfg(target_os = "android")]
    {
        let listen = status
            .listen
            .clone()
            .ok_or_else(|| "slice did not report a listen address.".to_string())?;
        let endpoint = match vpn::local_socks_endpoint(&listen) {
            Ok(endpoint) => endpoint,
            Err(err) => {
                let runtime = runtime.clone();
                let _ = tauri::async_runtime::spawn_blocking(move || runtime.stop()).await;
                return Err(err);
            }
        };
        if let Err(err) = vpn::start(&app, endpoint.0, endpoint.1).await {
            let runtime = runtime.clone();
            let _ = tauri::async_runtime::spawn_blocking(move || runtime.stop()).await;
            return Err(err);
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = &app;

    Ok(status)
}

#[tauri::command]
async fn stop_proxy(
    app: tauri::AppHandle,
    runtime: tauri::State<'_, Arc<Runtime>>,
) -> Result<RuntimeStatus, String> {
    #[cfg(target_os = "android")]
    {
        if let Err(err) = vpn::stop(&app).await {
            runtime.push_log(&format!("[vpn] stop failed: {err}"));
        }
    }
    #[cfg(not(target_os = "android"))]
    let _ = &app;

    let runtime = runtime.inner().clone();
    tauri::async_runtime::spawn_blocking(move || runtime.stop())
        .await
        .map_err(|e| format!("stop task failed: {e}"))?
}

#[tauri::command]
fn runtime_status(runtime: tauri::State<'_, Arc<Runtime>>) -> RuntimeStatus {
    runtime.status()
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(vpn::plugin())
        .setup(|app| {
            #[cfg(mobile)]
            {
                if let Ok(dir) = app.path().app_data_dir() {
                    config_api::set_config_root(dir.join("slice"));
                }
            }
            let runtime = Arc::new(Runtime::default());
            #[cfg(target_os = "android")]
            runtime::set_global_runtime(runtime.clone());
            let sink: Arc<dyn Fn(&str) + Send + Sync> = {
                let runtime = runtime.clone();
                Arc::new(move |line: &str| runtime.push_log(line))
            };
            slice_proxy::logging::set_sink(Some(sink));
            app.manage(runtime);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            list_servers,
            save_server,
            load_settings,
            save_settings,
            ping_server,
            start_proxy,
            stop_proxy,
            runtime_status
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
