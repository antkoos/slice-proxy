use std::env;
use std::fs;
use std::net::ToSocketAddrs;
use std::path::{Path, PathBuf};
use std::process;

use serde::{Deserialize, Serialize};
use slice_proxy::config::{Config, Mode};
use slice_proxy::routing::{PortSpec, Protocol};

const DEFAULT_OUTBOUND: &str = "proxy";
const DEFAULT_DECOY_SNI: &str = "www.cloudflare.com";
const DEFAULT_ACCENT: &str = "#5eead4";
const DEFAULT_BACKGROUND: &str = "#090d12";
const DEFAULT_LISTEN: &str = "127.0.0.1:1080";
const DEFAULT_PING_DOMAIN: &str = "example.com";
const SERVER_PROFILE_ERROR: &str =
    "This file is a server profile. The app only connects as a client.";

/// One server's form model. `name` is the file stem and is not stored in TOML.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    pub name: String,
    pub server: String,
    pub user: String,
    pub psk: String,
    pub decoy_sni: String,
    pub udp: bool,
    pub padding: bool,
    pub default_outbound: String,
    pub outbounds: Vec<OutboundDto>,
    pub routes: Vec<RouteDto>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            server: String::new(),
            user: String::new(),
            psk: String::new(),
            decoy_sni: DEFAULT_DECOY_SNI.to_string(),
            udp: true,
            padding: true,
            default_outbound: DEFAULT_OUTBOUND.to_string(),
            outbounds: Vec::new(),
            routes: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct OutboundDto {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub server: String,
}

impl Default for OutboundDto {
    fn default() -> Self {
        Self {
            name: String::new(),
            kind: "socks5".to_string(),
            server: String::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteDto {
    pub outbound: String,
    pub protocol: String,
    pub domains: Vec<String>,
    pub ips: Vec<String>,
    pub ports: Vec<String>,
}

impl Default for RouteDto {
    fn default() -> Self {
        Self {
            outbound: DEFAULT_OUTBOUND.to_string(),
            protocol: "both".to_string(),
            domains: Vec::new(),
            ips: Vec::new(),
            ports: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServerEntry {
    pub name: String,
    pub path: String,
    pub config: AppConfig,
    pub error: Option<String>,
}

/// App-level preferences that slice itself does not know about.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct GuiSettings {
    pub accent: String,
    pub background: String,
    pub listen: String,
    pub ping_domain: String,
    pub selected_server: Option<String>,
}

impl Default for GuiSettings {
    fn default() -> Self {
        Self {
            accent: DEFAULT_ACCENT.to_string(),
            background: DEFAULT_BACKGROUND.to_string(),
            listen: DEFAULT_LISTEN.to_string(),
            ping_domain: DEFAULT_PING_DOMAIN.to_string(),
            selected_server: None,
        }
    }
}

static CONFIG_ROOT_OVERRIDE: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();

/// Set an explicit config directory (used on mobile where XDG/HOME are absent).
pub fn set_config_root(path: PathBuf) {
    let _ = CONFIG_ROOT_OVERRIDE.set(path);
}

fn config_root() -> PathBuf {
    if let Some(path) = CONFIG_ROOT_OVERRIDE.get() {
        return path.clone();
    }
    if let Some(xdg) = env::var_os("XDG_CONFIG_HOME") {
        let path = PathBuf::from(xdg);
        if !path.as_os_str().is_empty() {
            return path.join("slice");
        }
    }
    if let Some(home) = env::var_os("HOME") {
        return PathBuf::from(home).join(".config").join("slice");
    }
    PathBuf::from(".slice")
}

fn servers_dir(root: &Path) -> PathBuf {
    root.join("servers")
}

fn settings_path(root: &Path) -> PathBuf {
    root.join("gui.json")
}

fn valid_hex_color(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

fn validate_listen(raw: &str) -> Result<String, String> {
    let listen = raw.trim();
    if listen.is_empty() {
        return Err("Listen address must be host:port (for example 127.0.0.1:1080).".to_string());
    }
    if !listen
        .to_socket_addrs()
        .map(|mut addrs| addrs.next().is_some())
        .unwrap_or(false)
    {
        return Err(format!(
            "Listen address {listen:?} must be host:port (for example 127.0.0.1:1080)."
        ));
    }
    Ok(listen.to_string())
}

pub fn validate_ping_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() {
        return Err("Enter a domain to query (for example example.com).".to_string());
    }
    if domain.len() > 253 {
        return Err("Domain is too long.".to_string());
    }
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("{domain:?} is not a valid domain name."));
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(format!("{domain:?} is not a valid domain name."));
        }
    }
    Ok(domain)
}

fn validate_server_name(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("Give this server a name.".to_string());
    }
    if name.len() > 80 {
        return Err("Server name is too long.".to_string());
    }
    if name.starts_with('.')
        || name
            .chars()
            .any(|c| c == '/' || c == '\\' || c == '\0' || c.is_control())
    {
        return Err("Names can't contain / or \\ and can't start with a dot.".to_string());
    }
    Ok(name.to_string())
}

fn server_path(root: &Path, name: &str) -> PathBuf {
    servers_dir(root).join(format!("{name}.toml"))
}

fn normalize_kind(kind: &str) -> Result<&'static str, String> {
    match kind.trim().to_ascii_lowercase().as_str() {
        "socks5" | "" => Ok("socks5"),
        other => Err(format!(
            "unsupported outbound type {other:?} (only socks5 is supported)"
        )),
    }
}

fn normalize_protocol(raw: &str) -> Result<&'static str, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok("tcp"),
        "udp" => Ok("udp"),
        "both" | "" => Ok("both"),
        other => Err(format!(
            "protocol must be \"tcp\", \"udp\" or \"both\" (got {other:?})"
        )),
    }
}

#[derive(Serialize)]
struct OutboundFile<'a> {
    name: &'a str,
    #[serde(rename = "type")]
    kind: &'a str,
    server: &'a str,
}

#[derive(Serialize)]
struct RouteFile<'a> {
    outbound: &'a str,
    protocol: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    domains: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ips: Vec<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ports: Vec<&'a str>,
}

#[derive(Serialize)]
struct FileConfig<'a> {
    mode: &'a str,
    listen: &'a str,
    psk: &'a str,
    padding: bool,
    udp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_outbound: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    server: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    decoy_sni: Option<&'a str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    outbounds: Vec<OutboundFile<'a>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    routes: Vec<RouteFile<'a>>,
}

/// Convert a server form model into slice client TOML. `listen` comes from the
/// global GUI settings and is synced into every server file.
pub fn to_toml(cfg: &AppConfig, listen: &str) -> Result<String, String> {
    let listen = validate_listen(listen)?;
    let psk = cfg.psk.trim();
    if psk.is_empty() {
        return Err("Add the user's PSK.".to_string());
    }

    let server = {
        let trimmed = cfg.server.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    };
    let user = {
        let trimmed = cfg.user.trim();
        (!trimmed.is_empty()).then_some(trimmed)
    };
    let decoy_sni = {
        let trimmed = cfg.decoy_sni.trim();
        (!trimmed.is_empty() && trimmed != DEFAULT_DECOY_SNI).then_some(trimmed)
    };

    let mut outbounds = Vec::new();
    let mut routes = Vec::new();
    let mut default_outbound = None;

    let trimmed_default = cfg.default_outbound.trim();
    if !trimmed_default.is_empty() && trimmed_default != DEFAULT_OUTBOUND {
        default_outbound = Some(trimmed_default);
    }
    for ob in &cfg.outbounds {
        let kind = normalize_kind(&ob.kind)?;
        let name = ob.name.trim();
        if name.is_empty() {
            return Err("SOCKS5 outbound name must not be empty.".to_string());
        }
        let server = ob.server.trim();
        if server.is_empty() {
            return Err(format!("SOCKS5 outbound {name:?} requires a host:port."));
        }
        outbounds.push(OutboundFile { name, kind, server });
    }
    for (index, route) in cfg.routes.iter().enumerate() {
        let protocol =
            normalize_protocol(&route.protocol).map_err(|e| format!("Rule {}: {e}", index + 1))?;
        let outbound = route.outbound.trim();
        if outbound.is_empty() {
            return Err(format!("Rule {}: choose where traffic goes.", index + 1));
        }
        let domains: Vec<&str> = route
            .domains
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let ips: Vec<&str> = route
            .ips
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        let ports: Vec<&str> = route
            .ports
            .iter()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .collect();
        if domains.is_empty() && ips.is_empty() && ports.is_empty() {
            return Err(format!(
                "Rule {}: add at least one site, address, or port.",
                index + 1
            ));
        }
        routes.push(RouteFile {
            outbound,
            protocol,
            domains,
            ips,
            ports,
        });
    }

    let file = FileConfig {
        mode: "client",
        listen: &listen,
        psk,
        padding: cfg.padding,
        udp: cfg.udp,
        default_outbound,
        server,
        user,
        decoy_sni,
        outbounds,
        routes,
    };

    let mut text = toml::to_string_pretty(&file).map_err(|e| format!("serialize config: {e}"))?;
    if !text.ends_with('\n') {
        text.push('\n');
    }
    Ok(text)
}

/// Validate through slice's own parser and return canonical TOML + model.
fn validate_text(cfg: &AppConfig, listen: &str) -> Result<(String, AppConfig), String> {
    let text = to_toml(cfg, listen)?;
    let parsed: Config =
        toml::from_str(&text).map_err(|e| format!("Invalid configuration: {e}"))?;
    parsed.client_config().map_err(|e| format!("{e:#}"))?;
    let mut canonical = from_parsed(&parsed);
    canonical.name = cfg.name.clone();
    Ok((text, canonical))
}

fn from_parsed(cfg: &Config) -> AppConfig {
    AppConfig {
        name: String::new(),
        server: cfg.server.clone().unwrap_or_default(),
        user: cfg.user.clone().unwrap_or_default(),
        psk: cfg.psk.clone().unwrap_or_default(),
        decoy_sni: cfg.decoy_sni.clone(),
        udp: cfg.udp,
        padding: cfg.padding,
        default_outbound: cfg
            .default_outbound
            .clone()
            .unwrap_or_else(|| DEFAULT_OUTBOUND.to_string()),
        outbounds: cfg
            .outbounds
            .iter()
            .map(|ob| OutboundDto {
                name: ob.name.clone(),
                kind: "socks5".to_string(),
                server: ob.server.clone(),
            })
            .collect(),
        routes: cfg
            .routes
            .iter()
            .map(|route| RouteDto {
                outbound: route.outbound.clone(),
                protocol: match route.protocol {
                    Protocol::Tcp => "tcp".to_string(),
                    Protocol::Udp => "udp".to_string(),
                    Protocol::Both => "both".to_string(),
                },
                domains: route.domains.clone(),
                ips: route.ips.clone(),
                ports: route
                    .ports
                    .iter()
                    .map(|p| match p {
                        PortSpec::Int(n) => n.to_string(),
                        PortSpec::Str(s) => s.clone(),
                    })
                    .collect(),
            })
            .collect(),
    }
}

fn looks_like_server(parsed: &Config) -> bool {
    matches!(parsed.mode, Some(Mode::Server))
        || (parsed.mode.is_none()
            && !parsed.users.is_empty()
            && parsed.server.is_none()
            && parsed.user.is_none())
}

fn parse_server_text(name: &str, text: &str) -> (AppConfig, Option<String>) {
    let parsed: Config = match toml::from_str(text) {
        Ok(parsed) => parsed,
        Err(e) => {
            let mut cfg = AppConfig {
                name: name.to_string(),
                ..AppConfig::default()
            };
            cfg.name = name.to_string();
            return (cfg, Some(format!("Could not read this file: {e}")));
        }
    };
    let mut cfg = from_parsed(&parsed);
    cfg.name = name.to_string();
    let error = if looks_like_server(&parsed) {
        Some(SERVER_PROFILE_ERROR.to_string())
    } else {
        parsed.client_config().err().map(|e| format!("{e:#}"))
    };
    (cfg, error)
}

fn read_settings_in(root: &Path) -> GuiSettings {
    let mut settings = fs::read_to_string(settings_path(root))
        .ok()
        .and_then(|text| serde_json::from_str::<GuiSettings>(&text).ok())
        .unwrap_or_default();
    let defaults = GuiSettings::default();
    if !valid_hex_color(settings.accent.trim()) {
        settings.accent = defaults.accent;
    }
    if !valid_hex_color(settings.background.trim()) {
        settings.background = defaults.background;
    }
    settings.accent = settings.accent.trim().to_ascii_lowercase();
    settings.background = settings.background.trim().to_ascii_lowercase();
    settings.listen = validate_listen(&settings.listen).unwrap_or(defaults.listen);
    settings.ping_domain =
        validate_ping_domain(&settings.ping_domain).unwrap_or(defaults.ping_domain);
    settings
}

fn write_settings_raw(root: &Path, settings: &GuiSettings) -> Result<(), String> {
    let text = serde_json::to_string_pretty(settings).map_err(|e| format!("serialize: {e}"))?;
    write_private(&settings_path(root), &(text + "\n"))
}

fn list_servers_in(root: &Path) -> Vec<ServerEntry> {
    let dir = servers_dir(root);
    let mut entries = Vec::new();
    let Ok(read_dir) = fs::read_dir(&dir) else {
        return entries;
    };
    for item in read_dir.flatten() {
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("toml") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        let name = stem.to_string();
        let (config, error) = match fs::read_to_string(&path) {
            Ok(text) => parse_server_text(&name, &text),
            Err(e) => (
                AppConfig {
                    name: name.clone(),
                    ..AppConfig::default()
                },
                Some(format!("Could not read this file: {e}")),
            ),
        };
        entries.push(ServerEntry {
            name,
            path: path.to_string_lossy().into_owned(),
            config,
            error,
        });
    }
    entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    entries
}

fn save_server_in(
    root: &Path,
    name: &str,
    original_name: Option<&str>,
    config: AppConfig,
) -> Result<ServerEntry, String> {
    let name = validate_server_name(name)?;
    let target = server_path(root, &name);
    let original = original_name.map(str::trim).filter(|old| !old.is_empty());
    if original.is_none() && target.exists() {
        return Err(format!("A server named \"{name}\" already exists."));
    }
    let old_name = original.filter(|old| *old != name);
    if let Some(old) = old_name {
        validate_server_name(old)?;
    }

    let settings = read_settings_in(root);
    let mut cfg = config;
    cfg.name = name.clone();
    let (text, canonical) = validate_text(&cfg, &settings.listen)?;
    write_private(&target, &text)?;

    if let Some(old) = old_name {
        let old_path = server_path(root, old);
        if old_path != target {
            let _ = fs::remove_file(&old_path);
        }
        if settings.selected_server.as_deref() == Some(old) {
            let mut updated = settings;
            updated.selected_server = Some(name.clone());
            let _ = write_settings_raw(root, &updated);
        }
    }

    Ok(ServerEntry {
        name,
        path: target.to_string_lossy().into_owned(),
        config: canonical,
        error: None,
    })
}

fn save_settings_in(root: &Path, incoming: GuiSettings) -> Result<GuiSettings, String> {
    let accent = incoming.accent.trim().to_ascii_lowercase();
    if !valid_hex_color(&accent) {
        return Err("Accent color must look like #5eead4.".to_string());
    }
    let background = incoming.background.trim().to_ascii_lowercase();
    if !valid_hex_color(&background) {
        return Err("Background color must look like #090d12.".to_string());
    }
    let listen = validate_listen(&incoming.listen)?;
    let ping_domain = validate_ping_domain(&incoming.ping_domain)?;
    let selected_server = incoming
        .selected_server
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let previous = read_settings_in(root);
    let settings = GuiSettings {
        accent,
        background,
        listen,
        ping_domain,
        selected_server,
    };
    write_settings_raw(root, &settings)?;

    // Keep every valid server file's `listen` in sync with the global setting.
    if previous.listen != settings.listen {
        let dir = servers_dir(root);
        if let Ok(read_dir) = fs::read_dir(&dir) {
            for item in read_dir.flatten() {
                let path = item.path();
                if path.extension().and_then(|e| e.to_str()) != Some("toml") {
                    continue;
                }
                let Some(name) = path.file_stem().and_then(|s| s.to_str()) else {
                    continue;
                };
                let Ok(text) = fs::read_to_string(&path) else {
                    continue;
                };
                let Ok(parsed) = toml::from_str::<Config>(&text) else {
                    continue;
                };
                if looks_like_server(&parsed) || parsed.client_config().is_err() {
                    continue;
                }
                let mut cfg = from_parsed(&parsed);
                cfg.name = name.to_string();
                if let Ok((new_text, _)) = validate_text(&cfg, &settings.listen) {
                    let _ = write_private(&path, &new_text);
                }
            }
        }
    }

    Ok(settings)
}

fn write_private(path: &Path, text: &str) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
    }
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("invalid config path {}", path.display()))?
        .to_string_lossy();
    let tmp = path.with_file_name(format!(".{file_name}.tmp-{}", process::id()));
    if let Err(e) = fs::write(&tmp, text.as_bytes()) {
        return Err(format!("write {}: {e}", tmp.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp);
            return Err(format!("chmod {}: {e}", tmp.display()));
        }
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("replace {}: {e}", path.display()));
    }
    Ok(())
}

// ---------- Tauri command layer ----------

pub fn list_servers() -> Vec<ServerEntry> {
    list_servers_in(&config_root())
}

pub fn save_server(
    name: String,
    original_name: Option<String>,
    config: AppConfig,
) -> Result<ServerEntry, String> {
    save_server_in(&config_root(), &name, original_name.as_deref(), config)
}

pub fn load_settings() -> GuiSettings {
    read_settings_in(&config_root())
}

pub fn save_settings(settings: GuiSettings) -> Result<GuiSettings, String> {
    save_settings_in(&config_root(), settings)
}

pub fn server_file_path(name: &str) -> Result<PathBuf, String> {
    let name = validate_server_name(name)?;
    Ok(server_path(&config_root(), &name))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("slice-gui-config-test-{}-{name}", process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_client() -> AppConfig {
        AppConfig {
            name: String::new(),
            server: "proxy.example:20035".to_string(),
            user: "alice".to_string(),
            psk: "ab".repeat(32),
            decoy_sni: DEFAULT_DECOY_SNI.to_string(),
            udp: false,
            padding: true,
            default_outbound: "work".to_string(),
            outbounds: vec![OutboundDto {
                name: "work".to_string(),
                kind: "socks5".to_string(),
                server: "127.0.0.1:1090".to_string(),
            }],
            routes: vec![RouteDto {
                outbound: "direct".to_string(),
                protocol: "tcp".to_string(),
                domains: vec!["example.com".to_string()],
                ips: Vec::new(),
                ports: vec!["80".to_string(), "443".to_string()],
            }],
        }
    }

    #[test]
    fn settings_defaults_and_roundtrip() {
        let root = temp_root("settings");
        let defaults = read_settings_in(&root);
        assert_eq!(defaults.accent, DEFAULT_ACCENT);
        assert_eq!(defaults.listen, DEFAULT_LISTEN);
        assert_eq!(defaults.ping_domain, DEFAULT_PING_DOMAIN);
        assert_eq!(defaults.selected_server, None);

        let saved = save_settings_in(
            &root,
            GuiSettings {
                accent: "#FF8800".to_string(),
                background: "#111111".to_string(),
                listen: "127.0.0.1:19050".to_string(),
                ping_domain: "Example.COM".to_string(),
                selected_server: Some("home".to_string()),
            },
        )
        .unwrap();
        assert_eq!(saved.accent, "#ff8800");
        assert_eq!(saved.ping_domain, "example.com");
        let loaded = read_settings_in(&root);
        assert_eq!(loaded, saved);
        assert!(settings_path(&root).exists());
        assert!(
            save_settings_in(
                &root,
                GuiSettings {
                    listen: "bad".into(),
                    ..loaded.clone()
                }
            )
            .is_err()
        );
    }

    #[test]
    fn server_save_list_roundtrip() {
        let root = temp_root("roundtrip");
        save_settings_in(
            &root,
            GuiSettings {
                listen: "127.0.0.1:19051".to_string(),
                ..GuiSettings::default()
            },
        )
        .unwrap();
        let entry = save_server_in(&root, "home", None, sample_client()).unwrap();
        let path = PathBuf::from(&entry.path);
        assert!(path.exists());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("mode = \"client\"\n"));
        assert!(text.contains("listen = \"127.0.0.1:19051\""));
        assert!(text.contains("udp = false"));
        assert!(!text.contains("decoy_sni"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let entries = list_servers_in(&root);
        assert_eq!(entries.len(), 1);
        let loaded = &entries[0];
        assert_eq!(loaded.name, "home");
        assert!(loaded.error.is_none());
        assert_eq!(loaded.config.server, "proxy.example:20035");
        assert_eq!(loaded.config.user, "alice");
        assert_eq!(loaded.config.udp, false);
        assert_eq!(loaded.config.default_outbound, "work");
        assert_eq!(loaded.config.outbounds.len(), 1);
        assert_eq!(loaded.config.routes.len(), 1);
        assert_eq!(loaded.config.routes[0].ports, vec!["80", "443"]);
    }

    #[test]
    fn rejects_invalid_configs_without_writing() {
        let root = temp_root("invalid");
        let basic = sample_client();
        for (label, bad) in [
            (
                "bad secret",
                AppConfig {
                    psk: "zz".to_string(),
                    ..basic.clone()
                },
            ),
            (
                "missing server",
                AppConfig {
                    server: String::new(),
                    ..basic.clone()
                },
            ),
            (
                "missing user",
                AppConfig {
                    user: String::new(),
                    ..basic.clone()
                },
            ),
            (
                "bad route outbound",
                AppConfig {
                    routes: vec![RouteDto {
                        outbound: "missing".to_string(),
                        ..RouteDto::default()
                    }],
                    ..basic.clone()
                },
            ),
            (
                "bad domain pattern",
                AppConfig {
                    routes: vec![RouteDto {
                        outbound: "direct".to_string(),
                        domains: vec!["http://x".to_string()],
                        ..RouteDto::default()
                    }],
                    ..basic.clone()
                },
            ),
            (
                "rule without selectors",
                AppConfig {
                    routes: vec![RouteDto {
                        outbound: "direct".to_string(),
                        ..RouteDto::default()
                    }],
                    ..basic.clone()
                },
            ),
        ] {
            let err = save_server_in(&root, "bad", None, bad).unwrap_err();
            assert!(!err.is_empty(), "{label}");
            assert!(!server_path(&root, "bad").exists(), "{label} wrote a file");
        }
    }

    #[test]
    fn bad_global_listen_blocks_saving() {
        let root = temp_root("badlisten");
        // A settings file with an unusable listen falls back to the default,
        // so a valid server still saves under the fallback address.
        fs::write(
            settings_path(&root),
            r##"{"listen":"not-an-address","accent":"#5eead4","background":"#090d12","ping_domain":"example.com"}"##,
        )
        .unwrap();
        assert_eq!(read_settings_in(&root).listen, DEFAULT_LISTEN);
        save_server_in(&root, "home", None, sample_client()).unwrap();
        let text = fs::read_to_string(server_path(&root, "home")).unwrap();
        assert!(text.contains(&format!("listen = \"{DEFAULT_LISTEN}\"")));
    }

    #[test]
    fn server_profile_is_flagged() {
        let root = temp_root("serverprofile");
        let dir = servers_dir(&root);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("old.toml"),
            format!(
                "mode = \"server\"\nlisten = \"0.0.0.0:20035\"\n[[users]]\nname = \"alice\"\npsk = \"{}\"\n",
                "cd".repeat(32)
            ),
        )
        .unwrap();
        let entries = list_servers_in(&root);
        assert_eq!(entries.len(), 1);
        let error = entries[0].error.clone().expect("server profile flagged");
        assert!(error.contains("server profile"), "{error}");
        assert_eq!(entries[0].config.name, "old");
    }

    #[test]
    fn rename_moves_file_and_updates_selection() {
        let root = temp_root("rename");
        save_settings_in(
            &root,
            GuiSettings {
                selected_server: Some("home".to_string()),
                ..GuiSettings::default()
            },
        )
        .unwrap();
        save_server_in(&root, "home", None, sample_client()).unwrap();
        assert!(server_path(&root, "home").exists());
        let renamed = save_server_in(&root, "work", Some("home"), sample_client()).unwrap();
        assert_eq!(renamed.name, "work");
        assert!(!server_path(&root, "home").exists());
        assert!(server_path(&root, "work").exists());
        assert_eq!(
            read_settings_in(&root).selected_server.as_deref(),
            Some("work")
        );
        assert!(save_server_in(&root, "work", None, sample_client()).is_err());
        assert!(save_server_in(&root, "work", Some("work"), sample_client()).is_ok());
        assert!(save_server_in(&root, "../evil", None, sample_client()).is_err());
    }

    #[test]
    fn listen_change_syncs_existing_server_files() {
        let root = temp_root("sync");
        save_server_in(&root, "home", None, sample_client()).unwrap();
        save_settings_in(
            &root,
            GuiSettings {
                listen: "127.0.0.1:19052".to_string(),
                ..GuiSettings::default()
            },
        )
        .unwrap();
        let text = fs::read_to_string(server_path(&root, "home")).unwrap();
        assert!(text.contains("listen = \"127.0.0.1:19052\""), "{text}");
        let entries = list_servers_in(&root);
        assert!(entries[0].error.is_none());
    }
}
