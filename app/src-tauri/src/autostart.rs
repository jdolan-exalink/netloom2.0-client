//! Inicio con la sesión. En Windows se usa una tarea programada con privilegios
//! elevados (una entrada en `Run` no puede elevar sin mostrar UAC en cada inicio).

use netloom_core::{Error, ErrorKind};

#[cfg(windows)]
pub fn set(enabled: bool) -> Result<(), Error> {
    use std::os::windows::process::CommandExt;
    const TASK: &str = "NETLoomVPN";
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let exe = std::env::current_exe().map_err(Error::from)?;
    let tr = format!("\"{}\"", exe.display());
    let args: Vec<&str> = if enabled {
        vec!["/create", "/tn", TASK, "/tr", &tr, "/sc", "ONLOGON", "/rl", "HIGHEST", "/f"]
    } else {
        vec!["/delete", "/tn", TASK, "/f"]
    };
    let out = std::process::Command::new("schtasks.exe")
        .args(&args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(Error::from)?;
    if out.status.success() || !enabled {
        Ok(())
    } else {
        Err(Error::new(ErrorKind::Permission, "No se pudo configurar el inicio automático."))
    }
}

#[cfg(not(windows))]
pub fn set(_enabled: bool) -> Result<(), Error> {
    Err(Error::new(ErrorKind::Unsupported, "El inicio automático llega con el soporte de Linux y macOS."))
}
