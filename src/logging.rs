//! Process-wide log sink.
//!
//! The CLI keeps the default behaviour (write to stderr). Embedded consumers
//! such as the desktop GUI can install a sink to capture log lines.

use std::sync::{Arc, OnceLock, RwLock};

type Sink = Arc<dyn Fn(&str) + Send + Sync>;

static SINK: OnceLock<RwLock<Option<Sink>>> = OnceLock::new();

fn slot() -> &'static RwLock<Option<Sink>> {
    SINK.get_or_init(|| RwLock::new(None))
}

/// Install (or clear) the global log sink. None restores stderr output.
pub fn set_sink(sink: Option<Sink>) {
    if let Ok(mut guard) = slot().write() {
        *guard = sink;
    }
}

/// Format and dispatch one log line to the installed sink, or stderr.
pub fn log(args: std::fmt::Arguments<'_>) {
    let message = args.to_string();
    let sink = slot().read().ok().and_then(|guard| guard.clone());
    match sink {
        Some(sink) => sink(&message),
        None => eprintln!("{message}"),
    }
}

/// Log through the process-wide sink (stderr by default).
#[macro_export]
macro_rules! slog {
    ($($arg:tt)*) => {
        $crate::logging::log(format_args!($($arg)*))
    };
}
