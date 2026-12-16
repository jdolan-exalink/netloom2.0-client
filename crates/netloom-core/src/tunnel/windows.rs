//! Windows: usa WireGuard para Windows (firmado por WireGuard LLC) como servicio de túnel.
//!
//! A diferencia del cliente anterior, no descarga binarios en tiempo de ejecución:
//! usa la instalación oficial o los binarios que el instalador de NETLoom deja en
//! `Program Files\NETLoom\wireguard`. Siguiente paso previsto: embeber `wireguard-nt`.

use super::{now_unix, parse_dump_peers, parse_wg_dump, wg_set_args, write_psk_file, TunnelBackend, TunnelStats, INTERFACE};
use crate::mesh::MeshAction;
use std::collections::HashMap;
use std::sync::Mutex;
use crate::error::{Error, ErrorKind, Result};
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::process::Command;

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
/// Código de `sc query` cuando el servicio no existe.
const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;

pub struct WindowsBackend {
    tunnel_dir: PathBuf,
    /// Clave pública del hub, para distinguirlo de los peers del mesh en `wg show`.
    hub_key: Mutex<Option<String>>,
    /// Puede haber reglas del mesh en el Firewall de Windows (también de una ejecución anterior).
    firewall_dirty: std::sync::atomic::AtomicBool,
}

impl WindowsBackend {
    pub fn new(tunnel_dir: PathBuf) -> Self {
        Self { tunnel_dir, hub_key: Mutex::new(None), firewall_dirty: std::sync::atomic::AtomicBool::new(true) }
    }

    /// Corre un script de PowerShell con `-EncodedCommand`: no pasa por ningún archivo que otro
    /// proceso pueda cambiar entre que se escribe y se ejecuta. `powershell.exe` sale de
    /// System32 (carpeta conocida), no del PATH. Devuelve la salida.
    async fn powershell(script: &str) -> Result<String> {
        let exe = system_tool(r"WindowsPowerShell\v1.0\powershell.exe");
        let encoded = crate::firewall::powershell_encoded(script);
        let out = Self::run(&exe, &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded]).await?;
        if !out.status.success() {
            return Err(tool_error("PowerShell (firewall)", &out));
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    }

    async fn dump(&self) -> Result<Option<String>> {
        let Some(wg) = Self::find_tool("wg.exe") else { return Ok(None) };
        let out = Self::run(&wg, &["show", INTERFACE, "dump"]).await?;
        if !out.status.success() {
            return Ok(None);
        }
        Ok(Some(String::from_utf8_lossy(&out.stdout).into_owned()))
    }

    fn conf_path(&self) -> PathBuf {
        self.tunnel_dir.join(format!("{INTERFACE}.conf"))
    }

    fn service_name() -> String {
        format!("WireGuardTunnel${INTERFACE}")
    }

    fn find_tool(name: &str) -> Option<PathBuf> {
        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                candidates.push(dir.join("wireguard").join(name));
            }
        }
        // Program Files del sistema (carpeta conocida), no de %ProgramFiles%: lo que se ejecuta
        // como Administrador no puede salir de una variable que cambia quien lanza la app.
        if let Some(pf) = crate::paths::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles) {
            candidates.push(pf.join("WireGuard").join(name));
        }
        candidates.into_iter().find(|p| p.is_file())
    }

    fn wireguard_exe() -> Result<PathBuf> {
        Self::find_tool("wireguard.exe").ok_or_else(|| {
            Error::new(
                ErrorKind::Tunnel,
                "No se encontró WireGuard. Reinstalá NETLoom con su instalador, que lo incluye.",
            )
        })
    }

    async fn run(program: &Path, args: &[&str]) -> Result<std::process::Output> {
        let mut cmd = Command::new(program);
        cmd.args(args).creation_flags(CREATE_NO_WINDOW).kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .map_err(|_| Error::new(ErrorKind::Tunnel, format!("{} no respondió", program.display())))??;
        Ok(out)
    }

    async fn service_exists() -> bool {
        match Self::run(&system_tool("sc.exe"), &["query", &Self::service_name()]).await {
            Ok(out) => out.status.code() != Some(ERROR_SERVICE_DOES_NOT_EXIST),
            Err(_) => false,
        }
    }

    async fn wait_service_gone(timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while tokio::time::Instant::now() < deadline {
            if !Self::service_exists().await {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        false
    }

    /// Carpeta del túnel accesible solo para Administradores y SYSTEM
    /// (por defecto ProgramData deja leer y crear archivos a cualquier usuario).
    async fn prepare_dir(&self) -> Result<()> {
        tokio::fs::create_dir_all(&self.tunnel_dir).await?;
        let dir = self.tunnel_dir.to_string_lossy().to_string();
        let out = Self::run(
            &system_tool("icacls.exe"),
            &[&dir, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F"],
        )
        .await?;
        if !out.status.success() {
            return Err(Error::new(ErrorKind::Permission, "No se pudieron restringir los permisos de la carpeta del túnel."));
        }
        Ok(())
    }
}

/// Programa de System32 (carpeta conocida del sistema, no `%SystemRoot%` ni el PATH).
fn system_tool(rel: &str) -> PathBuf {
    crate::paths::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_System)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32"))
        .join(rel)
}

fn tool_error(what: &str, out: &std::process::Output) -> Error {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let msg: String = stderr.lines().next().unwrap_or("").chars().take(200).collect();
    // ERROR_ACCESS_DENIED = 5
    let kind = if out.status.code() == Some(5) { ErrorKind::Permission } else { ErrorKind::Tunnel };
    Error::new(kind, format!("{what} falló (código {:?}) {msg}", out.status.code()))
}

#[async_trait]
impl TunnelBackend for WindowsBackend {
    async fn up(&self, cfg: &TunnelConfig) -> Result<()> {
        let wg = Self::wireguard_exe()?;
        self.down().await?;
        self.prepare_dir().await?;
        let path = self.conf_path();
        tokio::fs::write(&path, cfg.to_conf()).await?;
        let path_s = path.to_string_lossy().to_string();
        let out = Self::run(&wg, &["/installtunnelservice", &path_s]).await?;
        if !out.status.success() {
            let _ = tokio::fs::remove_file(&path).await;
            return Err(tool_error("wireguard /installtunnelservice", &out));
        }
        *self.hub_key.lock().unwrap() = Some(cfg.server_public_key.as_str().to_owned());
        Ok(())
    }

    async fn down(&self) -> Result<()> {
        if Self::service_exists().await {
            if let Ok(wg) = Self::wireguard_exe() {
                let _ = Self::run(&wg, &["/uninstalltunnelservice", INTERFACE]).await;
            }
            if !Self::wait_service_gone(Duration::from_secs(8)).await {
                // Último recurso, directo contra el Service Control Manager.
                let svc = Self::service_name();
                let _ = Self::run(&system_tool("sc.exe"), &["stop", &svc]).await;
                let _ = Self::wait_service_gone(Duration::from_secs(5)).await;
                let _ = Self::run(&system_tool("sc.exe"), &["delete", &svc]).await;
                if !Self::wait_service_gone(Duration::from_secs(5)).await {
                    return Err(Error::new(ErrorKind::Tunnel, "No se pudo detener el servicio del túnel."));
                }
            }
        }
        let _ = tokio::fs::remove_file(self.conf_path()).await;
        *self.hub_key.lock().unwrap() = None;
        // Las reglas se quitan recién con el túnel abajo (nunca un túnel sin su filtro). Si no se
        // pudieron quitar, quedan marcadas para el próximo `down`.
        if self.firewall_dirty.swap(false, std::sync::atomic::Ordering::SeqCst) {
            if let Err(e) = Self::powershell(&crate::firewall::windows_teardown_script()).await {
                self.firewall_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
                tracing::warn!("[firewall] no se pudieron quitar las reglas del mesh: {e}");
            }
        }
        Ok(())
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        let Some(dump) = self.dump().await? else { return Ok(None) };
        let hub = self.hub_key.lock().unwrap().clone();
        Ok(parse_wg_dump(&dump, now_unix(), hub.as_deref()))
    }

    async fn peer_handshakes(&self) -> Result<HashMap<String, u64>> {
        let dump = self.dump().await?.unwrap_or_default();
        Ok(parse_dump_peers(&dump).into_iter().map(|p| (p.public_key, p.latest_handshake)).collect())
    }

    /// `wg.exe set` sobre el túnel de WireGuard para Windows (habla con el servicio por su
    /// named pipe, que solo admite Administradores y SYSTEM, igual que la app).
    async fn apply_mesh(&self, action: &MeshAction) -> Result<()> {
        let wg = Self::find_tool("wg.exe")
            .ok_or_else(|| Error::new(ErrorKind::Tunnel, "No se encontró wg.exe de WireGuard."))?;
        let psk = match action {
            MeshAction::Probe { preshared_key, .. } => Some(write_psk_file(&self.tunnel_dir, preshared_key.as_ref())?),
            _ => None,
        };
        let psk_arg = psk.as_ref().map(|p| p.path().to_string_lossy().into_owned()).unwrap_or_default();
        let args = wg_set_args(INTERFACE, action, &psk_arg);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = Self::run(&wg, &refs).await?;
        drop(psk); // wg ya la leyó; en los caminos de error se borra igual al salir
        if !out.status.success() {
            return Err(tool_error("wg set", &out));
        }
        Ok(())
    }

    /// Reglas de bloqueo del Firewall de Windows en el grupo «NetLoom mesh», limitadas a la
    /// interfaz del túnel. La app corre como Administrador (instala el servicio del túnel), así
    /// que puede crearlas; WFP directo no hace falta para esto. Si el firewall está apagado para
    /// la red del túnel, las reglas no sirven: se devuelve error y el equipo no dice que filtra.
    async fn apply_inbound(&self, rules: &[crate::firewall::InboundRule]) -> Result<()> {
        self.firewall_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
        // Varios scripts si hay muchas reglas (límite de la línea de comandos); en orden.
        let mut out = String::new();
        for chunk in crate::firewall::windows_scripts(INTERFACE, rules) {
            out = Self::powershell(&chunk).await?;
        }
        if out.lines().any(|l| l.trim() == crate::firewall::WINDOWS_OK) {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Unsupported, "El Firewall de Windows está apagado para la red del túnel: las reglas del mesh no se aplican."))
        }
    }

    /// La regla marca del grupo sigue ahí (nadie borró las reglas por fuera).
    async fn inbound_present(&self) -> Result<bool> {
        let out = Self::powershell(&crate::firewall::windows_present_script()).await?;
        Ok(out.lines().any(|l| l.trim() == crate::firewall::WINDOWS_OK))
    }

    fn describe(&self) -> String {
        match Self::wireguard_exe() {
            Ok(p) => format!("WireGuard para Windows ({})", p.display()),
            Err(_) => "WireGuard para Windows (no instalado)".into(),
        }
    }
}
