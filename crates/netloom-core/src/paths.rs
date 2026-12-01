//! Ubicaciones de datos. Nada se guarda junto al ejecutable: así funciona
//! instalado en `Program Files` y sobrevive a actualizaciones.

use crate::error::{Error, ErrorKind, Result};
use directories::ProjectDirs;
use std::path::PathBuf;

/// Directorios de la aplicación.
#[derive(Debug, Clone)]
pub struct AppPaths {
    /// Perfiles y ajustes (`%APPDATA%\NETLoom`, `~/.config/netloom`, ...).
    pub config_dir: PathBuf,
    /// Logs (`%LOCALAPPDATA%\NETLoom\logs`, `~/.local/share/netloom/logs`, ...).
    pub log_dir: PathBuf,
    /// Archivos de túnel que lee el servicio del sistema. En Windows vive en
    /// `ProgramData` porque el servicio corre como SYSTEM; se protege con ACL.
    pub tunnel_dir: PathBuf,
}

impl AppPaths {
    pub fn discover() -> Result<Self> {
        let dirs = ProjectDirs::from("io", "NETLoom", "NETLoom").ok_or_else(|| {
            Error::new(ErrorKind::Storage, "No se pudo determinar la carpeta de usuario")
        })?;
        Ok(Self {
            config_dir: dirs.config_dir().to_path_buf(),
            log_dir: dirs.data_local_dir().join("logs"),
            tunnel_dir: default_tunnel_dir(),
        })
    }

    /// Para tests y para desarrollo: todo bajo un mismo directorio.
    pub fn under(root: impl Into<PathBuf>) -> Self {
        let root = root.into();
        Self {
            config_dir: root.join("config"),
            log_dir: root.join("logs"),
            tunnel_dir: root.join("tunnel"),
        }
    }

    pub fn ensure(&self) -> Result<()> {
        for d in [&self.config_dir, &self.log_dir] {
            std::fs::create_dir_all(d)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
fn default_tunnel_dir() -> PathBuf {
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("NETLoom").join("tunnel")
}

#[cfg(not(windows))]
fn default_tunnel_dir() -> PathBuf {
    PathBuf::from("/run/netloom")
}
