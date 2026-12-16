//! Backends que levantan el túnel WireGuard en cada sistema operativo.

use crate::error::{Error, ErrorKind, Result};
use crate::firewall::InboundRule;
use crate::mesh::MeshAction;
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use serde::Serialize;
use std::collections::HashMap;

#[cfg(all(unix, not(target_os = "android")))]
pub mod helper;
#[cfg(any(target_os = "android", test))]
pub mod android;
pub mod mock;
#[cfg(all(unix, not(target_os = "android")))]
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
    /// Estadísticas: handshake del hub y tráfico total (hub + enlaces directos del mesh).
    /// `None` si el túnel no está levantado.
    async fn stats(&self) -> Result<Option<TunnelStats>>;
    /// Descripción para el log ("WireGuard for Windows 0.5.3", "wg-quick", ...).
    fn describe(&self) -> String;

    /// Último handshake (unix) de cada peer de la interfaz, por clave pública.
    async fn peer_handshakes(&self) -> Result<HashMap<String, u64>> {
        Err(Error::new(ErrorKind::Unsupported, "Este backend no soporta mesh."))
    }
    /// Aplica un cambio de enlace directo del mesh sobre la interfaz ya levantada.
    async fn apply_mesh(&self, _action: &MeshAction) -> Result<()> {
        Err(Error::new(ErrorKind::Unsupported, "Este backend no soporta mesh."))
    }
    /// Reglas `inbound` del mesh con el firewall local: reemplaza todas las anteriores de una
    /// vez. `Err` si no se pudieron aplicar (entonces el equipo no dice que filtra). Se quitan
    /// con [`TunnelBackend::down`].
    async fn apply_inbound(&self, _rules: &[InboundRule]) -> Result<()> {
        Err(Error::new(ErrorKind::Unsupported, "Este equipo no puede aplicar las reglas del mesh con un firewall local."))
    }
    /// Las reglas aplicadas siguen en el firewall (nadie las borró por fuera). Barato: el
    /// controlador lo pregunta cada minuto y, si faltan, las vuelve a aplicar.
    async fn inbound_present(&self) -> Result<bool> {
        Err(Error::new(ErrorKind::Unsupported, "Este equipo no tiene firewall local para el mesh."))
    }
}

/// Una línea de peer de `wg show <iface> dump`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpPeer {
    pub public_key: String,
    pub latest_handshake: u64,
    pub rx: u64,
    pub tx: u64,
}

/// Parsea los peers de `wg show <iface> dump`.
///
/// Primera línea: la interfaz. Siguientes: un peer por línea, separado por tabs:
/// `public_key preshared_key endpoint allowed_ips latest_handshake rx tx keepalive`.
pub fn parse_dump_peers(out: &str) -> Vec<DumpPeer> {
    out.lines()
        .filter(|l| !l.trim().is_empty())
        .skip(1)
        .filter_map(|line| {
            let f: Vec<&str> = line.split('\t').collect();
            if f.len() < 8 {
                return None;
            }
            Some(DumpPeer {
                public_key: f[0].trim().to_owned(),
                latest_handshake: f[4].trim().parse().ok()?,
                rx: f[5].trim().parse().ok()?,
                tx: f[6].trim().parse().ok()?,
            })
        })
        .collect()
}

/// Estadísticas a partir del dump: el handshake es el del hub (`hub_key`; si no se conoce,
/// el primer peer) y el tráfico es la suma de todos los peers, para contar también el mesh.
pub fn parse_wg_dump(out: &str, now_unix: u64, hub_key: Option<&str>) -> Option<TunnelStats> {
    let peers = parse_dump_peers(out);
    let hub = match hub_key {
        Some(k) => peers.iter().find(|p| p.public_key == k)?,
        None => peers.first()?,
    };
    Some(TunnelStats {
        rx_bytes: peers.iter().map(|p| p.rx).sum(),
        tx_bytes: peers.iter().map(|p| p.tx).sum(),
        last_handshake_secs: (hub.latest_handshake > 0).then(|| now_unix.saturating_sub(hub.latest_handshake)),
    })
}

/// Argumentos de `wg set <iface> ...` para una acción del mesh. Los valores ya vienen
/// validados (clave base64 de 32 bytes, `SocketAddr`, `IpAddr`) y van como argumentos
/// separados, sin shell de por medio.
///
/// La clave del par va por archivo (`psk_file`, ver [`write_psk_file`]): nunca en la línea de
/// comandos, que cualquier proceso del equipo puede leer.
pub fn wg_set_args(iface: &str, action: &MeshAction, psk_file: &str) -> Vec<String> {
    let mut a = vec!["set".to_owned(), iface.to_owned(), "peer".to_owned()];
    match action {
        MeshAction::Probe { public_key, endpoint, keepalive, .. } => {
            a.extend([
                public_key.clone(),
                "endpoint".into(),
                endpoint.to_string(),
                "allowed-ips".into(),
                String::new(),
                "persistent-keepalive".into(),
                keepalive.to_string(),
                "preshared-key".into(),
                psk_file.to_owned(),
            ]);
        }
        MeshAction::Route { public_key, tunnel_ip } => {
            let prefix = if tunnel_ip.is_ipv4() { 32 } else { 128 };
            a.extend([public_key.clone(), "allowed-ips".into(), format!("{tunnel_ip}/{prefix}")]);
        }
        MeshAction::Remove { public_key } => a.extend([public_key.clone(), "remove".into()]),
    }
    a
}

/// Archivo con la clave del par para `wg set ... preshared-key <archivo>`, en el directorio
/// del túnel (solo el dueño puede leerlo). Sin clave queda vacío y `wg` la quita. Se borra al
/// soltarlo, también si `wg` falla o no arranca: la clave no queda en disco.
pub struct PskFile(std::path::PathBuf);

impl PskFile {
    pub fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for PskFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

pub fn write_psk_file(dir: &std::path::Path, key: Option<&crate::wgconf::WgKey>) -> std::io::Result<PskFile> {
    use std::io::Write as _;
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    // Nombre propio en cada uso: nada que borrar antes (un antivirus puede tener el anterior abierto).
    let name = format!("mesh-{}-{}.psk", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = PskFile(dir.join(name));
    let mut f = opts.open(file.path())?;
    if let Some(k) = key {
        writeln!(f, "{}", k.expose())?; // si falla, `file` se suelta y se borra
    }
    Ok(file)
}

/// Backend adecuado para este sistema. En Android no hay uno "de sistema": la app arma
/// un [`android::AndroidBackend`] con el puente al plugin Kotlin.
#[cfg(not(target_os = "android"))]
pub fn platform_backend(tunnel_dir: std::path::PathBuf) -> Box<dyn TunnelBackend> {
    #[cfg(windows)]
    {
        Box::new(windows::WindowsBackend::new(tunnel_dir))
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: geteuid has no preconditions and cannot fail.
        let root = unsafe { libc::geteuid() } == 0;
        linux_backend(root, tunnel_dir)
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Box::new(unix::WgQuickBackend::new(tunnel_dir))
    }
}

/// Linux: the app runs as the user and asks the root service (`netloom-helper`); run as root
/// (development, servers) it drives wg-quick itself.
#[cfg(target_os = "linux")]
pub fn linux_backend(root: bool, tunnel_dir: std::path::PathBuf) -> Box<dyn TunnelBackend> {
    if root {
        Box::new(unix::WgQuickBackend::new(tunnel_dir))
    } else {
        Box::new(helper::HelperBackend::new(helper::SOCKET.into()))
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

    #[cfg(target_os = "linux")]
    #[test]
    fn on_linux_the_app_goes_through_the_helper_unless_it_is_root() {
        let dir = std::path::PathBuf::from("/tmp/x");
        assert!(linux_backend(false, dir.clone()).describe().contains("netloom-helper"));
        assert_eq!(linux_backend(true, dir).describe(), "wg-quick");
    }

    #[test]
    fn parses_dump() {
        let out = "privkey\tpubkey\t51820\toff\nPEERKEY\t(none)\t1.2.3.4:51820\t10.0.0.0/8\t1000\t2048\t4096\t25\n";
        let s = parse_wg_dump(out, 1030, None).unwrap();
        assert_eq!(s, TunnelStats { rx_bytes: 2048, tx_bytes: 4096, last_handshake_secs: Some(30) });
    }

    #[test]
    fn hub_handshake_and_total_traffic_with_mesh_peers() {
        let out = "i\tp\t51821\toff\n\
                   MESH\t(none)\t5.6.7.8:51821\t100.169.0.9/32\t1020\t100\t200\t5\n\
                   HUB\t(none)\t1.2.3.4:51820\t100.169.0.0/16\t900\t1000\t2000\t25\n";
        let s = parse_wg_dump(out, 1000, Some("HUB")).unwrap();
        assert_eq!(s, TunnelStats { rx_bytes: 1100, tx_bytes: 2200, last_handshake_secs: Some(100) });
        assert_eq!(parse_wg_dump(out, 1000, Some("OTRO")), None);
        assert_eq!(parse_dump_peers(out).len(), 2);
    }

    #[test]
    fn no_handshake_yet() {
        let out = "i\nP\t(none)\t(none)\t10.0.0.0/8\t0\t0\t148\t25\n";
        assert_eq!(parse_wg_dump(out, 5, None).unwrap().last_handshake_secs, None);
    }

    #[test]
    fn interface_without_peer() {
        assert_eq!(parse_wg_dump("i\n", 5, None), None);
    }

    #[test]
    fn wg_set_arguments() {
        let probe = MeshAction::Probe { public_key: "K".into(), endpoint: "1.2.3.4:5".parse().unwrap(), keepalive: 5, preshared_key: None };
        // La clave va siempre por archivo (vacío = sin clave), nunca en la línea de comandos.
        assert_eq!(
            wg_set_args("netloom0", &probe, "/t/mesh.psk"),
            ["set", "netloom0", "peer", "K", "endpoint", "1.2.3.4:5", "allowed-ips", "", "persistent-keepalive", "5",
             "preshared-key", "/t/mesh.psk"]
        );
        let route = MeshAction::Route { public_key: "K".into(), tunnel_ip: "100.169.0.9".parse().unwrap() };
        assert_eq!(wg_set_args("x", &route, "f")[3..], ["K", "allowed-ips", "100.169.0.9/32"]);
        assert_eq!(wg_set_args("x", &MeshAction::Remove { public_key: "K".into() }, "f")[3..], ["K", "remove"]);
    }

    #[test]
    fn psk_file_holds_the_key_or_nothing() {
        let dir = std::env::temp_dir().join(format!("nl-psk-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = crate::wgconf::WgKey::parse("k", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=").unwrap();
        let f = write_psk_file(&dir, Some(&key)).unwrap();
        let path = f.path().to_owned();
        let text = std::fs::read_to_string(&path).unwrap();
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777
        };
        drop(f); // también si `wg` falla o no arranca: el guardián la borra
        let gone = !path.exists();
        let empty = write_psk_file(&dir, None).unwrap();
        let empty_text = std::fs::read_to_string(empty.path()).unwrap();
        let other = write_psk_file(&dir, None).unwrap();
        let distinct = other.path() != empty.path();
        drop((empty, other));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(text.trim(), key.expose());
        #[cfg(unix)]
        assert_eq!(mode, 0o600);
        assert!(gone, "la clave quedó en disco");
        assert_eq!(empty_text, "");
        assert!(distinct, "cada uso tiene su propio archivo");
    }
}
