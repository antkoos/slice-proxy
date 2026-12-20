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
    /// Client: this user's own 32-byte PSK (64 hex chars).
    pub psk: Option<String>,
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
    pub users: Vec<UserConfig>,
}

/// One server-side user entry: a display name and that user's own 32-byte PSK.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct UserConfig {
    pub name: String,
    pub psk: String,
}

/// Validated client view derived from the unified Config.
#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub listen: String,
    pub server: String,
    pub user: String,
    pub psk: [u8; 32],
    pub padding: bool,
    pub udp: bool,
    pub routing: RoutingTable,
    pub decoy_sni: String,
    /// Test-only escape hatch: permit non-global literal/resolved targets.
    #[doc(hidden)]
    pub test_allow_non_global: bool,
}

/// Validated per-user key stored by the server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserKey {
    pub name: String,
    pub psk: [u8; 32],
}

/// Validated server view derived from the unified Config.
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub listen: String,
    pub users: Vec<UserKey>,
    pub padding: bool,
    pub udp: bool,
    /// Test-only escape hatch: permit non-global literal/resolved targets.
    #[doc(hidden)]
    pub test_allow_non_global: bool,
}

pub fn decode_psk(hex_str: &str) -> Result<[u8; 32]> {
    let bytes = hex::decode(hex_str.trim()).context("psk must be hex")?;
    if bytes.len() != 32 {
        return Err(anyhow!("psk must decode to 32 bytes (got {})", bytes.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Opaque, ticket-like PSK identity for a user, derived from that user's own PSK.
pub fn derive_identity(psk: &[u8; 32], user: &str) -> Vec<u8> {
    let mac = hmac_sha256(psk, format!("slice-id:{user}").as_bytes());
    hex::encode(mac).into_bytes()
}

impl Config {
    pub fn client_config(&self) -> Result<ClientConfig> {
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
        let psk = self
            .psk
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| anyhow!("client mode requires 'psk' (32-byte hex)"))?;
        let psk = decode_psk(psk)?;
        let routing = RoutingTable::build(
            self.default_outbound.as_deref(),
            &self.routes,
            &self.outbounds,
        )?;
        Ok(ClientConfig {
            listen: self.listen.clone(),
            server,
            user,
            psk,
            padding: self.padding,
            udp: self.udp,
            routing,
            decoy_sni: self.decoy_sni.clone(),
            test_allow_non_global: false,
        })
    }

    pub fn server_config(&self) -> Result<ServerConfig> {
        if self.listen.trim().is_empty() {
            bail!("server mode requires non-empty 'listen'");
        }
        if self.users.is_empty() {
            bail!("server mode requires at least one [[users]] entry");
        }
        let mut names = std::collections::HashSet::new();
        let mut users = Vec::with_capacity(self.users.len());
        for entry in &self.users {
            let name = entry.name.trim();
            if name.is_empty() {
                bail!("'users' entries must have a non-empty name");
            }
            if !names.insert(name.to_string()) {
                bail!("duplicate user name {name:?}");
            }
            let psk = decode_psk(&entry.psk).with_context(|| format!("user {name:?}"))?;
            users.push(UserKey {
                name: name.to_string(),
                psk,
            });
        }
        if self.default_outbound.is_some() || !self.outbounds.is_empty() || !self.routes.is_empty()
        {
            bail!("routing rules and outbounds are client-only");
        }
        Ok(ServerConfig {
            listen: self.listen.clone(),
            users,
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
                crate::slog!(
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
    let cfg: Config = toml::from_str(&s).map_err(|e| {
        let msg = e.to_string();
        if msg.contains("master_secret") {
            anyhow!(
                "parse config {}: {msg} (master_secret was replaced by per-user PSKs: use [[users]] with name/psk on the server and psk on the client)",
                path.display()
            )
        } else {
            anyhow!("parse config {}: {msg}", path.display())
        }
    })?;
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
            crate::slog!(
                "warning: {} has permissions {:04o} and contains PSK secrets; consider chmod 600",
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

pub fn server_psk_resolver(cfg: &ServerConfig) -> PskResolver {
    let table: Vec<(Vec<u8>, [u8; 32])> = cfg
        .users
        .iter()
        .map(|u| (derive_identity(&u.psk, &u.name), u.psk))
        .collect();
    Arc::new(move |id: &[u8]| {
        table
            .iter()
            .find(|(ident, _)| ident.as_slice() == id)
            .map(|(_, psk)| *psk)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const MASTER: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    const BOB_PSK: &str = "1111111111111111111111111111111111111111111111111111111111111111";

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
psk = "{MASTER}"
padding = false
udp = false
server = "proxy.example:8443"
user = "alice"
decoy_sni = "decoy.example"

[[users]]
name = "alice"
psk = "{MASTER}"

[[users]]
name = "bob"
psk = "{BOB_PSK}"
"#
        );
        let cfg: Config = toml::from_str(&both).unwrap();
        assert_eq!(cfg.mode, Some(Mode::Client));
        let cc = cfg.client_config().unwrap();
        assert_eq!(cc.listen, "127.0.0.1:1080");
        assert_eq!(cc.server, "proxy.example:8443");
        assert_eq!(cc.user, "alice");
        assert_eq!(cc.psk, decode_psk(MASTER).unwrap());
        assert!(!cc.padding);
        assert!(!cc.udp);
        assert_eq!(cc.decoy_sni, "decoy.example");
        let sc = cfg.server_config().unwrap();
        assert_eq!(sc.listen, "127.0.0.1:1080");
        assert_eq!(
            sc.users,
            vec![
                UserKey {
                    name: "alice".to_string(),
                    psk: decode_psk(MASTER).unwrap(),
                },
                UserKey {
                    name: "bob".to_string(),
                    psk: decode_psk(BOB_PSK).unwrap(),
                },
            ]
        );
        assert!(!sc.udp);

        let server_only = format!(
            r#"
mode = "server"
listen = "0.0.0.0:8443"

[[users]]
name = "alice"
psk = "{MASTER}"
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
psk = "{MASTER}"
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
psk = "{MASTER}"
user = "alice"
"#
        );
        let cfg: Config = toml::from_str(&missing_server).unwrap();
        assert!(cfg.client_config().is_err());

        let missing_psk = r#"
listen = "127.0.0.1:1080"
server = "proxy.example:8443"
user = "alice"
"#;
        let cfg: Config = toml::from_str(missing_psk).unwrap();
        assert!(cfg.client_config().is_err());

        let short_psk = r#"
listen = "127.0.0.1:1080"
psk = "00"
server = "proxy.example:8443"
user = "alice"
"#;
        let cfg: Config = toml::from_str(short_psk).unwrap();
        assert!(cfg.client_config().is_err());

        let no_users = r#"
listen = "0.0.0.0:8443"
"#;
        let cfg: Config = toml::from_str(no_users).unwrap();
        assert!(cfg.server_config().is_err());

        let unknown = r#"
listen = "127.0.0.1:1080"
psk = "00"
typ = "x"
"#;
        assert!(toml::from_str::<Config>(unknown).is_err());
    }

    #[test]
    fn per_user_psk_validation_and_identity_mapping() {
        let bad_server = [
            (
                "empty name",
                format!(
                    r#"
listen = "0.0.0.0:8443"
[[users]]
name = "  "
psk = "{MASTER}"
"#
                ),
            ),
            (
                "duplicate name",
                format!(
                    r#"
listen = "0.0.0.0:8443"
[[users]]
name = "alice"
psk = "{MASTER}"
[[users]]
name = "alice"
psk = "{BOB_PSK}"
"#
                ),
            ),
            (
                "bad psk",
                r#"
listen = "0.0.0.0:8443"
[[users]]
name = "alice"
psk = "zz"
"#
                .to_string(),
            ),
            (
                "short psk",
                r#"
listen = "0.0.0.0:8443"
[[users]]
name = "alice"
psk = "00"
"#
                .to_string(),
            ),
        ];
        for (label, text) in bad_server {
            let cfg: Config = toml::from_str(&text).unwrap();
            assert!(cfg.server_config().is_err(), "{label}");
        }

        let text = format!(
            r#"
listen = "0.0.0.0:8443"
[[users]]
name = "alice"
psk = "{MASTER}"
[[users]]
name = "bob"
psk = "{BOB_PSK}"
"#
        );
        let cfg: Config = toml::from_str(&text).unwrap();
        let sc = cfg.server_config().unwrap();
        let resolver = server_psk_resolver(&sc);
        let alice_psk = decode_psk(MASTER).unwrap();
        let bob_psk = decode_psk(BOB_PSK).unwrap();
        assert_eq!(
            resolver(&derive_identity(&alice_psk, "alice")),
            Some(alice_psk)
        );
        assert_eq!(resolver(&derive_identity(&bob_psk, "bob")), Some(bob_psk));
        // One user's PSK does not authenticate another name, and unknown
        // identities get nothing.
        assert_eq!(resolver(&derive_identity(&alice_psk, "bob")), None);
        assert_eq!(resolver(b"nope"), None);
    }

    #[test]
    fn legacy_master_secret_is_rejected_with_a_hint() {
        let root = tmp_dir("legacy");
        let path = root.join("config.toml");
        fs::write(
            &path,
            format!(
                r#"
mode = "server"
listen = "0.0.0.0:8443"
master_secret = "{MASTER}"
users = ["alice"]
"#
            ),
        )
        .unwrap();
        let err = load_config(&path).unwrap_err().to_string();
        assert!(err.contains("master_secret"), "{err}");
        assert!(err.contains("per-user PSKs"), "{err}");

        assert!(
            toml::from_str::<Config>(&format!("master_secret = \"{MASTER}\"\nlisten = \"x\""))
                .is_err()
        );
        assert!(toml::from_str::<Config>("users = [\"alice\"]\nlisten = \"x\"").is_err());
        let _ = fs::remove_dir_all(&root);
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
psk = "{MASTER}"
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
default_outbound = "direct"

[[users]]
name = "alice"
psk = "{MASTER}"
"#
        );
        let cfg: Config = toml::from_str(&server).unwrap();
        assert!(cfg.server_config().is_err());

        // Reserved/duplicate outbound names and unknown references are rejected.
        for bad in [
            format!(
                r#"
listen = "127.0.0.1:1080"
psk = "{MASTER}"
server = "p:1"
user = "alice"
default_outbound = "missing"
"#
            ),
            format!(
                r#"
listen = "127.0.0.1:1080"
psk = "{MASTER}"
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
psk = "{MASTER}"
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