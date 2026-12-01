//! Linux y macOS (etapa 2): `wg-quick` con la config en una carpeta 0700 y archivo 0600.
//! Requiere privilegios de root; el plan es mover esto a un servicio privilegiado
//! pequeño (systemd / launchd) y que la UI corra como usuario normal.

use super::{now_unix, parse_wg_dump, TunnelBackend, TunnelStats, INTERFACE};
use crate::error::{Error, ErrorKind, Result};
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

pub struct WgQuickBackend {
    tunnel_dir: PathBuf,
}

impl WgQuickBackend {
    pub fn new(tunnel_dir: PathBuf) -> Self {
        Self { tunnel_dir }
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
        Ok(())
    }

    async fn down(&self) -> Result<()> {
        let path = self.conf_path();
        if path.exists() {
            let p = path.to_string_lossy().to_string();
            let _ = Self::run("wg-quick", &["down", &p]).await;
            let _ = std::fs::remove_file(&path);
        }
        Ok(())
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        let iface = self.real_interface();
        let out = match Self::run("wg", &["show", &iface, "dump"]).await {
            Ok(o) if o.status.success() => o,
            _ => return Ok(None),
        };
        Ok(parse_wg_dump(&String::from_utf8_lossy(&out.stdout), now_unix()))
    }

    fn describe(&self) -> String {
        "wg-quick".into()
    }
}
