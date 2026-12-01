//! Logs rotativos diarios (7 días) en la carpeta de datos del usuario.
//! El núcleo nunca registra secretos: sus tipos sensibles se imprimen como `***`.

use std::path::Path;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_appender::rolling::{Builder, Rotation};
use tracing_subscriber::{fmt, layer::SubscriberExt, util::SubscriberInitExt, EnvFilter};

const PREFIX: &str = "netloom";

pub fn init(dir: &Path) -> Option<WorkerGuard> {
    let appender = Builder::new()
        .rotation(Rotation::DAILY)
        .filename_prefix(PREFIX)
        .filename_suffix("log")
        .max_log_files(7)
        .build(dir)
        .ok()?;
    let (writer, guard) = tracing_appender::non_blocking(appender);
    let filter = EnvFilter::try_from_env("NETLOOM_LOG").unwrap_or_else(|_| EnvFilter::new("info"));
    let registry = tracing_subscriber::registry()
        .with(filter)
        .with(fmt::layer().with_writer(writer).with_ansi(false).with_target(false));
    if cfg!(debug_assertions) {
        registry.with(fmt::layer().with_target(false)).try_init().ok()?;
    } else {
        registry.try_init().ok()?;
    }
    Some(guard)
}

/// Últimas `max` líneas del log más reciente.
pub fn tail(dir: &Path, max: usize) -> Vec<String> {
    let newest = std::fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(PREFIX))
        .max_by_key(|e| e.metadata().and_then(|m| m.modified()).ok());
    let Some(entry) = newest else { return Vec::new() };
    let text = std::fs::read_to_string(entry.path()).unwrap_or_default();
    let lines: Vec<String> = text.lines().map(str::to_owned).collect();
    lines[lines.len().saturating_sub(max)..].to_vec()
}
