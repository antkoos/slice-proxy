use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;

use slice_proxy::config::{load_config, resolve_config_path, resolve_mode, Mode};
use slice_proxy::relay::{run_client, run_server};

#[derive(Parser)]
#[command(name = "slice", about = "TLS 1.3 PSK proxy with Vision-style splice")]
struct Cli {
    /// Config file path. If omitted, searches $SLICE_CONFIG, ./config.toml,
    /// <exe dir>/config.toml, $XDG_CONFIG_HOME/slice/config.toml (or
    /// ~/.config/slice/config.toml), and /etc/slice/config.toml.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Run mode. Optional if the config file sets 'mode'.
    #[command(subcommand)]
    cmd: Option<Commands>,
}

#[derive(Subcommand, Clone, Copy)]
enum Commands {
    /// Run the proxy server (TLS-PSK listener)
    Server,
    /// Run the SOCKS5 client (TLS-PSK dialer)
    Client,
}

impl From<Commands> for Mode {
    fn from(c: Commands) -> Self {
        match c {
            Commands::Server => Mode::Server,
            Commands::Client => Mode::Client,
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let path = resolve_config_path(cli.config.as_deref())?;
    eprintln!("loaded config {}", path.display());
    let raw = load_config(&path)?;
    let mode = resolve_mode(cli.cmd.map(Mode::from), &raw)?;
    match mode {
        Mode::Server => run_server(raw.server_config()?).await,
        Mode::Client => run_client(raw.client_config()?).await,
    }
}
