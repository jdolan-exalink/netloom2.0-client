//! Linux y macOS (etapa 2): `wg-quick` con la config en una carpeta 0700 y archivo 0600.
//! Requiere privilegios de root; el plan es mover esto a un servicio privilegiado
//! pequeño (systemd / launchd) y que la UI corra como usuario normal.

use super::{now_unix, parse_dump_peers, parse_wg_dump, wg_set_args, write_psk_file, TunnelBackend, TunnelStats, INTERFACE};
use crate::mesh::MeshAction;
use std::collections::HashMap;
use std::sync::Mutex;
use crate::error::{Error, ErrorKind, Result};
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

pub struct WgQuickBackend {
    tunnel_dir: PathBuf,
    hub_key: Mutex<Option<String>>,
}

impl WgQuickBackend {
    pub fn new(tunnel_dir: PathBuf) -> Self {
        Self { tunnel_dir, hub_key: Mutex::new(None) }
    }

    async fn dump(&self) -> Option<String> {
        let iface = self.real_interface();
        match Self::run("wg", &["show", &iface, "dump"]).await {
            Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).into_owned()),
            _ => None,
        }
    }

    fn conf_path(&self) -> PathBuf {
        self.tunnel_dir.join(format!("{INTERFACE}.conf"))
    }

    async fn run(program: &str, args: &[&str]) -> Result<std::process::Output> {
        let mut cmd = Command::new(program);
        cmd.args(args).kill_on_drop(true);
        tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .map_err(|_| Error::new(ErrorKind::Tunnel, format!("{program} no respondió")))?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Error::new(ErrorKind::Tunnel, format!("No se encontró '{program}'. Instalá wireguard-tools."))
                } else {
                    e.into()
                }
            })
    }

    /// En macOS `wg-quick` crea una interfaz `utunN` y guarda el nombre real aparte.
    fn real_interface(&self) -> String {
        if cfg!(target_os = "macos") {
            if let Ok(name) = std::fs::read_to_string(format!("/var/run/wireguard/{INTERFACE}.name")) {
                return name.trim().to_owned();
            }
        }
        INTERFACE.to_owned()
    }
}

#[async_trait]
impl TunnelBackend for WgQuickBackend {
    async fn up(&self, cfg: &TunnelConfig) -> Result<()> {
        self.down().await?;
        std::fs::create_dir_all(&self.tunnel_dir)?;
        std::fs::set_permissions(&self.tunnel_dir, std::fs::Permissions::from_mode(0o700))?;
        let path = self.conf_path();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(cfg.to_conf().as_bytes())?;
        }
        let p = path.to_string_lossy().to_string();
        let out = Self::run("wg-quick", &["up", &p]).await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let kind = if err.contains("root") || err.contains("Operation not permitted") {
                ErrorKind::Permission
            } else {
                ErrorKind::Tunnel
            };
            return Err(Error::new(kind, format!("wg-quick up falló: {}", err.lines().last().unwrap_or(""))));
        }
        *self.hub_key.lock().unwrap() = Some(cfg.server_public_key.as_str().to_owned());
        Ok(())
    }

    async fn down(&self) -> Result<()> {
        let path = self.conf_path();
        if path.exists() {
            let p = path.to_string_lossy().to_string();
            let _ = Self::run("wg-quick", &["down", &p]).await;
            let _ = std::fs::remove_file(&path);
        }
        *self.hub_key.lock().unwrap() = None;
        Ok(())
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        let Some(dump) = self.dump().await else { return Ok(None) };
        let hub = self.hub_key.lock().unwrap().clone();
        Ok(parse_wg_dump(&dump, now_unix(), hub.as_deref()))
    }

    async fn peer_handshakes(&self) -> Result<HashMap<String, u64>> {
        let dump = self.dump().await.unwrap_or_default();
        Ok(parse_dump_peers(&dump).into_iter().map(|p| (p.public_key, p.latest_handshake)).collect())
    }

    async fn apply_mesh(&self, action: &MeshAction) -> Result<()> {
        let psk = match action {
            MeshAction::Probe { preshared_key, .. } => Some(write_psk_file(&self.tunnel_dir, preshared_key.as_ref())?),
            _ => None,
        };
        let psk_arg = psk.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let args = wg_set_args(&self.real_interface(), action, &psk_arg);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = Self::run("wg", &refs).await?;
        if let Some(p) = &psk {
            let _ = std::fs::remove_file(p); // wg ya la leyó
        }
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(Error::new(ErrorKind::Tunnel, format!("wg set falló: {}", err.lines().last().unwrap_or(""))));
        }
        Ok(())
    }

    fn describe(&self) -> String {
        "wg-quick".into()
    }
}
