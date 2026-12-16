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

/// Carpeta conocida de Windows, preguntada al sistema (`SHGetKnownFolderPath`) y no a las
/// variables de entorno, que cualquiera que lance la app puede cambiar. Lo que corre con
/// privilegios (la carpeta del túnel, WireGuard, PowerShell) sale de acá.
#[cfg(windows)]
pub(crate) fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: `id` es un GUID válido, `p` recibe un buffer que reserva el sistema y se libera
    // con CoTaskMemFree (también si falla).
    let hr = unsafe { SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) };
    let out = if hr >= 0 && !p.is_null() {
        // SAFETY: el sistema devuelve un texto UTF-16 terminado en 0.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        let wide = unsafe { std::slice::from_raw_parts(p, len) };
        Some(PathBuf::from(std::ffi::OsString::from_wide(wide)))
    } else {
        None
    };
    if !p.is_null() {
        // SAFETY: `p` lo reservó SHGetKnownFolderPath.
        unsafe { CoTaskMemFree(p as *const core::ffi::c_void) };
    }
    out
}

#[cfg(windows)]
fn default_tunnel_dir() -> PathBuf {
    let base = known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramData).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("NETLoom").join("tunnel")
}

#[cfg(not(windows))]
fn default_tunnel_dir() -> PathBuf {
    PathBuf::from("/run/netloom")
}
