//! Puente Rust → Kotlin. Cada llamada bloquea hasta que `VpnPlugin` resuelve o rechaza
//! el `Invoke` (el núcleo las corre en `spawn_blocking`).

use netloom_core::tunnel::android::{BridgeStats, VpnBridge};
use netloom_core::{Error, ErrorKind};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tauri::plugin::PluginHandle;
use tauri::{Manager, Runtime};

/// Prefijo que pone el lado Kotlin cuando el usuario no dio el permiso de VPN.
const PERMISSION_DENIED: &str = "VPN_PERMISSION_DENIED";

pub struct PluginBridge<R: Runtime>(PluginHandle<R>);

impl<R: Runtime> PluginBridge<R> {
    pub(crate) fn new(handle: PluginHandle<R>) -> Self {
        Self(handle)
    }
}

/// El puente registrado por el plugin, listo para `AndroidBackend::new`.
pub fn bridge<R: Runtime, M: Manager<R>>(app: &M) -> Arc<dyn VpnBridge> {
    Arc::new(PluginBridge(app.state::<PluginBridge<R>>().0.clone()))
}

#[derive(Serialize)]
struct UpArgs<'a> {
    config: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StatsReply {
    up: bool,
    #[serde(default)]
    rx_bytes: u64,
    #[serde(default)]
    tx_bytes: u64,
    #[serde(default)]
    last_handshake_epoch_ms: u64,
}

fn map_err(e: tauri::plugin::mobile::PluginInvokeError) -> Error {
    let msg = e.to_string();
    if msg.contains(PERMISSION_DENIED) {
        Error::new(ErrorKind::Permission, "Android no dio permiso para crear la VPN. Aceptá el aviso de conexión VPN e intentá de nuevo.")
    } else {
        Error::new(ErrorKind::Tunnel, format!("Túnel de Android: {msg}"))
    }
}

impl<R: Runtime> VpnBridge for PluginBridge<R> {
    fn up(&self, conf: &str) -> netloom_core::error::Result<()> {
        self.0
            .run_mobile_plugin::<serde_json::Value>("up", UpArgs { config: conf })
            .map(|_| ())
            .map_err(map_err)
    }

    fn down(&self) -> netloom_core::error::Result<()> {
        self.0.run_mobile_plugin::<serde_json::Value>("down", ()).map(|_| ()).map_err(map_err)
    }

    fn stats(&self) -> netloom_core::error::Result<Option<BridgeStats>> {
        let r: StatsReply = self.0.run_mobile_plugin("stats", ()).map_err(map_err)?;
        Ok(r.up.then_some(BridgeStats {
            rx_bytes: r.rx_bytes,
            tx_bytes: r.tx_bytes,
            last_handshake_epoch_ms: r.last_handshake_epoch_ms,
        }))
    }
}
