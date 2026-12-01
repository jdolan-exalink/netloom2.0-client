//! Backends que levantan el túnel WireGuard en cada sistema operativo.

use crate::error::Result;
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use serde::Serialize;

pub mod mock;
#[cfg(unix)]
pub mod unix;
#[cfg(windows)]
pub mod windows;

/// Nombre de la interfaz/servicio del túnel.
pub const INTERFACE: &str = "netloom0";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TunnelStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Segundos desde el último handshake; `None` si todavía no hubo ninguno.
    pub last_handshake_secs: Option<u64>,
}

#[async_trait]
pub trait TunnelBackend: Send + Sync {
    /// Levanta (o reemplaza) el túnel con esta configuración.
    async fn up(&self, cfg: &TunnelConfig) -> Result<()>;
    /// Baja el túnel. Debe ser idempotente: si no existe, devuelve `Ok`.
    async fn down(&self) -> Result<()>;
    /// Estadísticas del peer; `None` si el túnel no está levantado.
    async fn stats(&self) -> Result<Option<TunnelStats>>;
    /// Descripción para el log ("WireGuard for Windows 0.5.3", "wg-quick", ...).
    fn describe(&self) -> String;
}

/// Parsea la salida de `wg show <iface> dump`.
///
/// Primera línea: la interfaz. Siguientes: un peer por línea, separado por tabs:
/// `public_key preshared_key endpoint allowed_ips latest_handshake rx tx keepalive`.
pub fn parse_wg_dump(out: &str, now_unix: u64) -> Option<TunnelStats> {
    let mut lines = out.lines().filter(|l| !l.trim().is_empty());
    lines.next()?; // interfaz
    let peer: Vec<&str> = lines.next()?.split('\t').collect();
    if peer.len() < 8 {
        return None;
    }
    let hs: u64 = peer[4].trim().parse().ok()?;
    let rx: u64 = peer[5].trim().parse().ok()?;
    let tx: u64 = peer[6].trim().parse().ok()?;
    Some(TunnelStats {
        rx_bytes: rx,
        tx_bytes: tx,
        last_handshake_secs: (hs > 0).then(|| now_unix.saturating_sub(hs)),
    })
}

/// Backend adecuado para este sistema.
pub fn platform_backend(tunnel_dir: std::path::PathBuf) -> Box<dyn TunnelBackend> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsBackend::new(tunnel_dir))
    }
    #[cfg(unix)]
    {
        Box::new(unix::WgQuickBackend::new(tunnel_dir))
    }
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dump() {
        let out = "privkey\tpubkey\t51820\toff\nPEERKEY\t(none)\t1.2.3.4:51820\t10.0.0.0/8\t1000\t2048\t4096\t25\n";
        let s = parse_wg_dump(out, 1030).unwrap();
        assert_eq!(s, TunnelStats { rx_bytes: 2048, tx_bytes: 4096, last_handshake_secs: Some(30) });
    }

    #[test]
    fn no_handshake_yet() {
        let out = "i\nP\t(none)\t(none)\t10.0.0.0/8\t0\t0\t148\t25\n";
        assert_eq!(parse_wg_dump(out, 5).unwrap().last_handshake_secs, None);
    }

    #[test]
    fn interface_without_peer() {
        assert_eq!(parse_wg_dump("i\n", 5), None);
    }
}
