use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::crypto::hmac_sha256;
use crate::routing::{OutboundConfig, RouteConfig, RoutingTable};
use crate::tls::PskResolver;

fn default_true() -> bool {
    true
}

fn default_sni() -> String {
    "www.cloudflare.com".to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Client,
    Server,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Client => "client",
            Mode::Server => "server",
        }
    }
}

/// Unified on-disk config. Common fields are shared; mode-specific fields are
/// validated/consumed depending on the resolved mode.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Optional when a CLI subcommand is given; required for no-arg startup.
    pub mode: Option<Mode>,
    /// Client: SOCKS5 listen address. Server: TLS-PSK proxy listen address.
    pub listen: String,
    pub master_secret: String,
    #[serde(default = "default_true")]
    pub padding: bool,
    /// Enable SOCKS5 UDP relay (all ports except DNS/53, which stays on the
    /// DNS-over-TCP path). Defaults to true; needs support on both sides.
    #[serde(default = "default_true")]
    pub udp: bool,

    // Client-mode routing fields.
    /// Outbound used when no rule matches; built-ins are "proxy", "direct"
    /// and "block". Defaults to "proxy".
    pub default_outbound: Option<String>,
    /// Additional named SOCKS5 (no-auth) outbounds.
    #[serde(default)]
    pub outbounds: Vec<OutboundConfig>,
    /// Ordered routing rules; first match wins.
    #[serde(default)]
    pub routes: Vec<RouteConfig>,

    // Client-mode fields.
    pub server: Option<String>,
    pub user: Option<String>,
    #[serde(default = "default_sni")]
    pub decoy_sni: String,

    // Server-mode fields.
    #[serde(default)]
    pub users: Vec<String>,
}

/// Validated client view derived from the unified Config.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub listen: String,
    pub server: String,
    pub user: String,
    pub master_secret: String,
    pub padding: bool,
    pub udp: bool,
    pub routing: RoutingTable,
    pub decoy_sni: String,
    /// Test-only escape hatch: permit non-global literal/resolved targets.
    #[doc(hidden)]
    pub test_allow_non_global: bool,
}

/// Validated server view derived from the unified Config.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: String,
    pub master_secret: String,
    pub users: Vec<String>,
    pub padding: bool,
    pub udp: bool,
    /// Test-only escape hatch: permit non-global literal/resolved targets.
    #[doc(hidden)]
    pub test_allow_non_global: bool,
}

pub fn decode_master(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).context("master_secret must be hex")?;
    if bytes.len() != 32 {
        return Err(anyhow!(
            "master_secret must decode to 32 bytes (got {})",
            bytes.len()
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Opaque, ticket-like PSK identity for a user, derived from the master secret.
pub fn derive_identity(master: &[u8; 32], user: &str) -> Vec<u8> {
    let mac = hmac_sha256(master, format!("slice-id:{user}").as_bytes());
    hex::encode(mac).into_bytes()
}

/// Per-user PSK derived from the master secret.
pub fn derive_psk(master: &[u8; 32], user: &str) -> [u8; 32] {
    hmac_sha256(master, format!("slice-psk:{user}").as_bytes())
}

impl Config {
    pub fn client_config(&self) -> Result<ClientConfig> {
        decode_master(&self.master_secret)?;
        if self.listen.trim().is_empty() {
            bail!("client mode requires non-empty 'listen'");
        }
        let server = self
            .server
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("client mode requires 'server'"))?;
        let user = self
            .user
            .clone()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("client mode requires 'user'"))?;
        let routing = RoutingTable::build(
            self.default_outbound.as_deref(),
            &self.routes,
            &self.outbounds,
        )?;
        Ok(ClientConfig {
            listen: self.listen.clone(),
            server,
            user,
            master_secret: self.master_secret.clone(),
            padding: self.padding,
            udp: self.udp,
            routing,
            decoy_sni: self.decoy_sni.clone(),
            test_allow_non_global: false,
        })
    }

    pub fn server_config(&self) -> Result<ServerConfig> {
        decode_master(&self.master_secret)?;
        if self.listen.trim().is_empty() {
            bail!("server mode requires non-empty 'listen'");
        }
        if self.users.is_empty() {
            bail!("server mode requires a non-empty 'users' list");
        }
        if self.users.iter().any(|u| u.trim().is_empty()) {
            bail!("'users' must not contain empty names");
        }
        if self.default_outbound.is_some() || !self.outbounds.is_empty() || !self.routes.is_empty()
        {
            bail!("routing rules and outbounds are client-only");
        }
        Ok(ServerConfig {
            listen: self.listen.clone(),
            master_secret: self.master_secret.clone(),
            users: self.users.clone(),
            padding: self.padding,
            udp: self.udp,
            test_allow_non_global: false,
        })
    }
}

/// Resolve the effective mode: explicit CLI mode wins over config mode.
pub fn resolve_mode(cli_mode: Option<Mode>, cfg: &Config) -> Result<Mode> {
    match (cli_mode, cfg.mode) {
        (Some(m), Some(cfg_m)) => {
            if m != cfg_m {
                eprintln!(
                    "warning: CLI mode '{}' overrides config mode '{}'",
                    m.as_str(),
                    cfg_m.as_str()
                );
            }
            Ok(m)
        }
        (Some(m), None) => Ok(m),
        (None, Some(m)) => Ok(m),
        (None, None) => Err(anyhow!(
            "no mode selected: pass 'server' or 'client', or set 'mode' in the config file"
        )),
    }
}

pub fn load_config(path: &Path) -> Result<Config> {
    let s = fs::read_to_string(path).with_context(|| format!("read config {}", path.display()))?;
    let cfg: Config =
        toml::from_str(&s).with_context(|| format!("parse config {}", path.display()))?;
    decode_master(&cfg.master_secret)?;
    #[cfg(unix)]
    warn_permissions(path);
    Ok(cfg)
}

#[cfg(unix)]
fn warn_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = fs::metadata(path) {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            eprintln!(
                "warning: {} has permissions {:04o} and contains master_secret; consider chmod 600",
                path.display(),
                mode
            );
        }
    }
}

/// Inputs for config discovery, separated from process globals for testability.
#[derive(Clone, Debug)]
pub struct DiscoveryContext {
    pub env_config: Option<PathBuf>,
    pub cwd: PathBuf,
    pub exe_dir: Option<PathBuf>,
    pub xdg_config_home: Option<PathBuf>,
    pub home: Option<PathBuf>,
}

impl DiscoveryContext {
    pub fn from_env() -> Self {
        let non_empty_env = |key: &str| -> Option<PathBuf> {
            env::var_os(key)
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        };
        let exe_dir = env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(Path::to_path_buf));
        let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        Self {
            env_config: non_empty_env("SLICE_CONFIG"),
            cwd,
            exe_dir,
            xdg_config_home: non_empty_env("XDG_CONFIG_HOME"),
            home: non_empty_env("HOME"),
        }
    }
}

/// Candidate config paths in priority order (excluding an explicit --config).
pub fn config_candidates(ctx: &DiscoveryContext) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Some(p) = &ctx.env_config {
        out.push(p.clone());
    }
    out.push(ctx.cwd.join("config.toml"));
    if let Some(dir) = &ctx.exe_dir {
        out.push(dir.join("config.toml"));
    }
    if let Some(xdg) = &ctx.xdg_config_home {
        out.push(xdg.join("slice").join("config.toml"));
    } else if let Some(home) = &ctx.home {
        out.push(home.join(".config").join("slice").join("config.toml"));
    }
    out.push(PathBuf::from("/etc/slice/config.toml"));
    out
}

pub fn resolve_config_path_with(
    explicit: Option<&Path>,
    ctx: &DiscoveryContext,
) -> Result<PathBuf> {
    if let Some(p) = explicit {
        if p.is_file() {
            return Ok(p.to_path_buf());
        }
        bail!("config file not found: {}", p.display());
    }
    let candidates = config_candidates(ctx);
    for c in &candidates {
        if c.is_file() {
            return Ok(c.clone());
        }
    }
    let searched = candidates
        .iter()
        .map(|p| format!("  {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    Err(anyhow!("no config.toml found; searched:\n{searched}"))
}

pub fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf> {
    resolve_config_path_with(explicit, &DiscoveryContext::from_env())
}

pub fn server_psk_resolver(cfg: &ServerConfig) -> Result<PskResolver> {
    let master = decode_master(&cfg.master_secret)?;
    let table: Vec<(Vec<u8>, [u8; 32])> = cfg
        .users
        .iter()
        .map(|u| (derive_identity(&master, u), derive_psk(&master, u)))
        .collect();
    Ok(Arc::new(move |id: &[u8]| {
        table
            .iter()
            .find(|(ident, _)| ident.as_slice() == id)
            .map(|(_, psk)| *psk)
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MASTER: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

    fn tmp_dir(tag: &str) -> PathBuf {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::SeqCst);
        let dir = env::temp_dir().join(format!(
            "slice-cfgtest-{}-{}-{}",
            std::process::id(),
            tag,
            n
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn unified_config_parses_and_validates_both_modes() {
        let both = format!(
            r#"
mode = "client"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
padding = false
udp = false
server = "proxy.example:8443"
user = "alice"
decoy_sni = "decoy.example"
users = ["alice", "bob"]
"#
        );
        let cfg: Config = toml::from_str(&both).unwrap();
        assert_eq!(cfg.mode, Some(Mode::Client));
        let cc = cfg.client_config().unwrap();
        assert_eq!(cc.listen, "127.0.0.1:1080");
        assert_eq!(cc.server, "proxy.example:8443");
        assert_eq!(cc.user, "alice");
        assert!(!cc.padding);
        assert!(!cc.udp);
        assert_eq!(cc.decoy_sni, "decoy.example");
        let sc = cfg.server_config().unwrap();
        assert_eq!(sc.listen, "127.0.0.1:1080");
        assert_eq!(sc.users, vec!["alice".to_string(), "bob".to_string()]);
        assert!(!sc.udp);

        let server_only = format!(
            r#"
mode = "server"
listen = "0.0.0.0:8443"
master_secret = "{MASTER}"
users = ["alice"]
"#
        );
        let cfg: Config = toml::from_str(&server_only).unwrap();
        assert_eq!(resolve_mode(None, &cfg).unwrap(), Mode::Server);
        assert!(cfg.server_config().is_ok());
        assert!(cfg.client_config().is_err());
    }

    #[test]
    fn client_defaults_and_validation_errors() {
        let minimal = format!(
            r#"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
server = "proxy.example:8443"
user = "alice"
"#
        );
        let cfg: Config = toml::from_str(&minimal).unwrap();
        let cc = cfg.client_config().unwrap();
        assert!(cc.padding);
        assert!(cc.udp);
        assert_eq!(cc.decoy_sni, "www.cloudflare.com");
        assert!(resolve_mode(None, &cfg).is_err());
        assert_eq!(
            resolve_mode(Some(Mode::Server), &cfg).unwrap(),
            Mode::Server
        );

        let missing_server = format!(
            r#"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
user = "alice"
"#
        );
        let cfg: Config = toml::from_str(&missing_server).unwrap();
        assert!(cfg.client_config().is_err());

        let no_users = format!(
            r#"
listen = "0.0.0.0:8443"
master_secret = "{MASTER}"
"#
        );
        let cfg: Config = toml::from_str(&no_users).unwrap();
        assert!(cfg.server_config().is_err());

        let unknown = r#"
listen = "127.0.0.1:1080"
master_secret = "00"
typ = "x"
"#;
        assert!(toml::from_str::<Config>(unknown).is_err());
    }

    #[test]
    fn discovery_candidate_order() {
        let ctx = DiscoveryContext {
            env_config: Some(PathBuf::from("/env/config.toml")),
            cwd: PathBuf::from("/work"),
            exe_dir: Some(PathBuf::from("/app/bin")),
            xdg_config_home: Some(PathBuf::from("/xdg")),
            home: Some(PathBuf::from("/home/u")),
        };
        assert_eq!(
            config_candidates(&ctx),
            vec![
                PathBuf::from("/env/config.toml"),
                PathBuf::from("/work/config.toml"),
                PathBuf::from("/app/bin/config.toml"),
                PathBuf::from("/xdg/slice/config.toml"),
                PathBuf::from("/etc/slice/config.toml"),
            ]
        );
        let ctx2 = DiscoveryContext {
            env_config: None,
            exe_dir: None,
            xdg_config_home: None,
            ..ctx
        };
        assert_eq!(
            config_candidates(&ctx2),
            vec![
                PathBuf::from("/work/config.toml"),
                PathBuf::from("/home/u/.config/slice/config.toml"),
                PathBuf::from("/etc/slice/config.toml"),
            ]
        );
    }

    #[test]
    fn discovery_picks_first_existing_and_explicit_missing_errors() {
        let root = tmp_dir("discover");
        let cwd = root.join("work");
        let xdg = root.join("xdg");
        fs::create_dir_all(&cwd).unwrap();
        fs::create_dir_all(xdg.join("slice")).unwrap();
        let xdg_cfg = xdg.join("slice").join("config.toml");
        fs::write(&xdg_cfg, "x = 1").unwrap();

        let ctx = DiscoveryContext {
            env_config: None,
            cwd: cwd.clone(),
            exe_dir: None,
            xdg_config_home: Some(xdg.clone()),
            home: None,
        };
        assert_eq!(resolve_config_path_with(None, &ctx).unwrap(), xdg_cfg);

        let cwd_cfg = cwd.join("config.toml");
        fs::write(&cwd_cfg, "x = 1").unwrap();
        assert_eq!(resolve_config_path_with(None, &ctx).unwrap(), cwd_cfg);

        let missing = root.join("missing.toml");
        assert!(resolve_config_path_with(Some(&missing), &ctx).is_err());
        assert_eq!(
            resolve_config_path_with(Some(&cwd_cfg), &ctx).unwrap(),
            cwd_cfg
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn routing_config_parses_and_is_client_only() {
        let text = format!(
            r#"
mode = "client"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
server = "proxy.example:8443"
user = "alice"
default_outbound = "up"

[[outbounds]]
name = "up"
type = "socks5"
server = "127.0.0.1:1080"

[[routes]]
outbound = "direct"
domains = [".lan", "*.corp.example", "exact.example"]
ips = ["10.0.0.0/8", "fd00::/8"]
ports = [80, "8000-8100"]

[[routes]]
outbound = "block"
protocol = "udp"
ports = [53]
"#
        );
        let cfg: Config = toml::from_str(&text).unwrap();
        let cc = cfg.client_config().unwrap();
        let direct = cc
            .routing
            .select(
                &crate::frame::Target::Domain("printer.lan".into(), 80),
                crate::routing::Protocol::Tcp,
            )
            .clone();
        assert!(matches!(direct, crate::routing::Outbound::Direct));
        let blocked = cc
            .routing
            .select(
                &crate::frame::Target::Domain("example.com".into(), 53),
                crate::routing::Protocol::Udp,
            )
            .clone();
        assert!(matches!(blocked, crate::routing::Outbound::Block));
        let default_up = cc
            .routing
            .select(
                &crate::frame::Target::Domain("example.com".into(), 443),
                crate::routing::Protocol::Tcp,
            )
            .clone();
        assert_eq!(
            default_up,
            crate::routing::Outbound::Socks5 {
                server: "127.0.0.1:1080".to_string()
            }
        );

        // Server mode refuses routing fields.
        let server = format!(
            r#"
mode = "server"
listen = "0.0.0.0:8443"
master_secret = "{MASTER}"
users = ["alice"]
default_outbound = "direct"
"#
        );
        let cfg: Config = toml::from_str(&server).unwrap();
        assert!(cfg.server_config().is_err());

        // Reserved/duplicate outbound names and unknown references are rejected.
        for bad in [
            format!(
                r#"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
server = "p:1"
user = "alice"
default_outbound = "missing"
"#
            ),
            format!(
                r#"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
server = "p:1"
user = "alice"

[[outbounds]]
name = "proxy"
type = "socks5"
server = "127.0.0.1:1080"
"#
            ),
            format!(
                r#"
listen = "127.0.0.1:1080"
master_secret = "{MASTER}"
server = "p:1"
user = "alice"

[[routes]]
outbound = "nope"
"#
            ),
        ] {
            let cfg: Config = toml::from_str(&bad).unwrap();
            assert!(cfg.client_config().is_err(), "expected error for {bad}");
        }
    }
}
