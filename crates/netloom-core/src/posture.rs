//! Postura del equipo (NetLoom 2.0 `docs/CLIENT_API.md`, "Device posture"): lo que el equipo
//! informa de sí mismo en cada latido, y el nombre y número de serie con los que el servidor lo
//! busca en el MDM/EDR (`docs/MDM-EDR.md`).
//!
//! Se lee cada [`REFRESH`] en una tarea aparte (en Windows es PowerShell, tarda segundos) y el
//! latido manda el último valor. Lo que no se puede leer va como `null` ("sin dato").

use ipnet::IpNet;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// Cada cuánto se vuelve a leer.
pub const REFRESH: Duration = Duration::from_secs(600);

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Posture {
    pub os: String,
    pub os_version: Option<String>,
    pub hostname: Option<String>,
    pub serial_number: Option<String>,
    pub disk_encrypted: Option<bool>,
    pub antivirus_enabled: Option<bool>,
    pub antivirus_up_to_date: Option<bool>,
    pub firewall_enabled: Option<bool>,
    /// Redes locales del equipo (CIDR), sin el túnel ni loopback. Se arma en cada latido
    /// ([`local_networks`]); sin dato, no se manda.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_networks: Option<Vec<String>>,
    /// Si corre cada proceso que pide el servidor (`posture.processes` de `GET /config` o del
    /// último latido), exactamente con esos textos ([`match_processes`]). Sin pedido o sin
    /// forma de saberlo en este sistema, no se manda ("sin dato").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub processes: Option<BTreeMap<String, bool>>,
}

/// Máximo de redes locales que acepta el servidor.
pub const MAX_LOCAL_NETWORKS: usize = 32;
/// Máximo de procesos que acepta el servidor en un latido.
pub const MAX_PROCESSES: usize = 64;

/// Una dirección de una interfaz local, con su prefijo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceAddr {
    pub name: String,
    pub ip: IpAddr,
    pub prefix: u8,
}

/// Redes locales para la postura (`local_networks`): cada dirección con su prefijo, llevada a
/// red (`192.168.1.23/24` → `192.168.1.0/24`). Quedan afuera las interfaces del túnel (por
/// nombre, sin distinguir mayúsculas), las direcciones del túnel, loopback, link-local
/// (`169.254.0.0/16`, `fe80::/10`), multicast, `0.0.0.0`/`::` y prefijos inválidos. Sin
/// repetidos, ordenadas, como máximo [`MAX_LOCAL_NETWORKS`].
pub fn local_networks(addrs: &[IfaceAddr], tunnel_ifaces: &[&str], tunnel_ips: &[IpAddr]) -> Vec<String> {
    let nets: BTreeSet<IpNet> = addrs
        .iter()
        .filter(|a| !tunnel_ifaces.iter().any(|t| t.eq_ignore_ascii_case(&a.name)))
        .filter(|a| !tunnel_ips.contains(&a.ip))
        .filter(|a| !skip_ip(a.ip))
        .filter_map(|a| IpNet::new(a.ip, a.prefix).ok())
        .filter(|n| n.prefix_len() > 0)
        .map(|n| n.trunc())
        .collect();
    nets.into_iter().take(MAX_LOCAL_NETWORKS).map(|n| n.to_string()).collect()
}

fn skip_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast(),
        IpAddr::V6(v6) => {
            // Una IPv4 mapeada (`::ffff:a.b.c.d`) se juzga como IPv4.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return skip_ip(IpAddr::V4(v4));
            }
            v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Direcciones de las interfaces de este equipo (Windows, Linux, macOS y Android).
pub fn interface_addrs() -> Vec<IfaceAddr> {
    if_addrs::get_if_addrs()
        .map(|ifs| {
            ifs.into_iter()
                .map(|i| {
                    let (ip, prefix) = match &i.addr {
                        if_addrs::IfAddr::V4(a) => (IpAddr::V4(a.ip), a.prefixlen),
                        if_addrs::IfAddr::V6(a) => (IpAddr::V6(a.ip), a.prefixlen),
                    };
                    IfaceAddr { name: i.name, ip, prefix }
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Un proceso en ejecución: los nombres con los que se lo puede reconocer y, si se pudo leer,
/// la ruta completa del ejecutable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProcInfo {
    pub names: Vec<String>,
    pub path: Option<String>,
}

/// Cómo comparar nombres y rutas en cada sistema (`docs/CLIENT_API.md`, «Running processes»).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchRules {
    /// Sin distinguir mayúsculas (Windows y macOS).
    pub case_insensitive: bool,
    /// `agent` y `agent.exe` son el mismo proceso, y `\` y `/` el mismo separador (Windows).
    pub windows: bool,
}

impl MatchRules {
    pub fn for_os(target_os: &str) -> Self {
        match target_os {
            "windows" => Self { case_insensitive: true, windows: true },
            "macos" => Self { case_insensitive: true, windows: false },
            _ => Self { case_insensitive: false, windows: false },
        }
    }

    fn norm_path(&self, p: &str) -> String {
        let p = if self.windows { p.replace('/', "\\") } else { p.to_owned() };
        if self.case_insensitive {
            p.to_lowercase()
        } else {
            p
        }
    }

    fn norm_name(&self, n: &str) -> String {
        let mut n = if self.case_insensitive { n.to_lowercase() } else { n.to_owned() };
        if self.windows && n.to_ascii_lowercase().ends_with(".exe") {
            n.truncate(n.len() - 4);
        }
        n
    }
}

/// Lo que pide el servidor, saneado: solo textos no vacíos, sin repetir, como máximo
/// [`MAX_PROCESSES`]. Los textos se mandan de vuelta tal cual llegaron.
pub fn wanted_processes(list: &[Value]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for v in list {
        let Some(s) = v.as_str() else { continue };
        if s.trim().is_empty() || s.len() > 1024 || out.iter().any(|x| x == s) {
            continue;
        }
        out.push(s.to_owned());
        if out.len() == MAX_PROCESSES {
            break;
        }
    }
    out
}

fn has_separator(s: &str) -> bool {
    s.contains('/') || s.contains('\\')
}

/// Último componente de una ruta (acepta `/` y `\\`).
pub fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// `{texto pedido: corre}` para exactamente los textos pedidos (como máximo [`MAX_PROCESSES`]).
/// Un texto con separador de carpetas es una ruta completa y se compara con la ruta del
/// ejecutable; si no, es un nombre y se compara con los nombres del proceso y con el último
/// componente de su ruta.
pub fn match_processes(wanted: &[String], running: &[ProcInfo], rules: MatchRules) -> BTreeMap<String, bool> {
    let paths: BTreeSet<String> = running.iter().filter_map(|p| p.path.as_deref()).map(|p| rules.norm_path(p)).collect();
    let names: BTreeSet<String> = running
        .iter()
        .flat_map(|p| p.names.iter().map(String::as_str).chain(p.path.as_deref().map(base_name)))
        .filter(|n| !n.is_empty())
        .map(|n| rules.norm_name(n))
        .collect();
    wanted
        .iter()
        .take(MAX_PROCESSES)
        .map(|w| {
            let hit = if has_separator(w) { paths.contains(&rules.norm_path(w)) } else { names.contains(&rules.norm_name(w)) };
            (w.clone(), hit)
        })
        .collect()
}

/// Lo que el controlador le pregunta al sistema en cada latido. Los tests lo reemplazan.
#[derive(Clone)]
pub struct Probe {
    pub interfaces: Arc<dyn Fn() -> Vec<IfaceAddr> + Send + Sync>,
    /// `None`: este sistema no sabe listar procesos (macOS y Android, por ahora).
    pub processes: Arc<dyn Fn() -> Option<Vec<ProcInfo>> + Send + Sync>,
    pub rules: MatchRules,
}

impl Probe {
    /// El sistema real.
    pub fn system() -> Self {
        Self {
            interfaces: Arc::new(interface_addrs),
            processes: Arc::new(running_processes),
            rules: MatchRules::for_os(std::env::consts::OS),
        }
    }
}

impl std::fmt::Debug for Probe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Probe").field("rules", &self.rules).finish_non_exhaustive()
    }
}

/// Procesos en ejecución. `None` donde todavía no se implementó (macOS, Android, iOS).
pub fn running_processes() -> Option<Vec<ProcInfo>> {
    #[cfg(windows)]
    {
        win_procs::list()
    }
    #[cfg(target_os = "linux")]
    {
        Some(linux_procs::list(std::path::Path::new("/proc")))
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        // macOS: falta leer la lista (libproc). Mientras tanto, "sin dato".
        None
    }
}

/// Linux: `/proc/<pid>/{comm,exe,cmdline}`. La ruta del ejecutable (`exe`) de procesos de otros
/// usuarios solo se lee con permisos; si no, se usa el primer argumento si es una ruta absoluta.
#[cfg(any(target_os = "linux", test))]
pub mod linux_procs {
    use super::{base_name, ProcInfo};
    use std::path::Path;

    /// Un proceso a partir de lo leído (cualquier parte puede faltar).
    pub fn from_parts(comm: Option<&str>, exe: Option<&str>, cmdline: Option<&[u8]>) -> ProcInfo {
        let mut names = Vec::new();
        if let Some(c) = comm.map(str::trim).filter(|c| !c.is_empty()) {
            names.push(c.to_owned());
        }
        // El kernel agrega " (deleted)" si el binario se reemplazó (una actualización).
        let exe = exe.map(|e| e.strip_suffix(" (deleted)").unwrap_or(e)).filter(|e| e.starts_with('/'));
        let argv0 = cmdline
            .and_then(|c| c.split(|b| *b == 0).next())
            .map(|a| String::from_utf8_lossy(a).into_owned())
            .filter(|a| !a.is_empty());
        if let Some(a) = &argv0 {
            names.push(base_name(a).to_owned());
        }
        let path = exe.map(str::to_owned).or_else(|| argv0.filter(|a| a.starts_with('/')));
        ProcInfo { names, path }
    }

    pub fn list(proc_root: &Path) -> Vec<ProcInfo> {
        let Ok(dir) = std::fs::read_dir(proc_root) else { return Vec::new() };
        dir.filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_str().is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
            .map(|e| {
                let d = e.path();
                let comm = std::fs::read_to_string(d.join("comm")).ok();
                let exe = std::fs::read_link(d.join("exe")).ok().and_then(|p| p.to_str().map(str::to_owned));
                let cmd = std::fs::read(d.join("cmdline")).ok();
                from_parts(comm.as_deref(), exe.as_deref(), cmd.as_deref())
            })
            .filter(|p| !p.names.is_empty() || p.path.is_some())
            .collect()
    }
}

/// Windows: instantánea de procesos (Toolhelp32) y la ruta de cada uno con
/// `QueryFullProcessImageNameW` (la app corre como administrador, así que ve los servicios).
#[cfg(windows)]
mod win_procs {
    use super::ProcInfo;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION};

    fn wide(buf: &[u16]) -> String {
        let end = buf.iter().position(|c| *c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..end])
    }

    fn image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: llamadas Win32 con un buffer propio de tamaño conocido; el handle se cierra siempre.
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return None;
            }
            let mut buf = [0u16; 1024];
            let mut len = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len);
            CloseHandle(h);
            (ok != 0 && len > 0).then(|| wide(&buf[..len as usize]))
        }
    }

    pub fn list() -> Option<Vec<ProcInfo>> {
        // SAFETY: instantánea Toolhelp32 estándar; `dwSize` inicializado y el handle se cierra.
        unsafe {
            let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap == INVALID_HANDLE_VALUE {
                return None;
            }
            let mut out = Vec::new();
            let mut e: PROCESSENTRY32W = std::mem::zeroed();
            e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            let mut more = Process32FirstW(snap, &mut e) != 0;
            while more {
                let name = wide(&e.szExeFile);
                out.push(ProcInfo { names: vec![name], path: image_path(e.th32ProcessID) });
                more = Process32NextW(snap, &mut e) != 0;
            }
            CloseHandle(snap);
            Some(out)
        }
    }
}

/// Solo números y puntos, como pide el servidor (`6.8.0-45-generic` → `6.8.0`).
pub fn clean_version(raw: &str) -> Option<String> {
    let v: String = raw.trim().chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let v = v.trim_matches('.').to_owned();
    (!v.is_empty()).then_some(v)
}

/// Texto sin controles, recortado; vacío → `None`.
pub fn clean_text(raw: &str, max: usize) -> Option<String> {
    let v: String = raw.chars().filter(|c| !c.is_control()).collect::<String>().trim().chars().take(max).collect();
    (!v.is_empty()).then_some(v)
}

/// `ConvertTo-Json` convierte un arreglo de un elemento en un valor suelto: se aceptan los dos.
fn items(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(Value::Null) | None => vec![],
        Some(x) => vec![x],
    }
}

fn truthy(v: &Value) -> Option<bool> {
    match v {
        Value::Bool(b) => Some(*b),
        Value::Number(n) => n.as_i64().map(|n| n == 1), // GpoBoolean: 1 = True
        Value::String(s) => match s.to_ascii_lowercase().as_str() {
            "true" | "1" => Some(true),
            "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

/// `productState` de Security Center (`AntiVirusProduct`): el segundo byte dice si está
/// prendido (0x10/0x11) y el tercero si las firmas están al día (0x00).
pub fn antivirus_state(states: &[u32]) -> (Option<bool>, Option<bool>) {
    if states.is_empty() {
        return (None, None);
    }
    let enabled: Vec<u32> = states.iter().copied().filter(|s| matches!((s >> 8) & 0xFF, 0x10 | 0x11)).collect();
    if enabled.is_empty() {
        return (Some(false), None);
    }
    (Some(true), Some(enabled.iter().any(|s| s & 0xFF == 0x00)))
}

/// El firewall de los perfiles en uso (red pública, privada o de dominio); si no se sabe cuáles
/// están en uso, todos.
pub fn firewall_state(profiles: &[(String, bool)], active: &[String]) -> Option<bool> {
    if profiles.is_empty() {
        return None;
    }
    let wanted: Vec<String> = active
        .iter()
        .map(|c| if c.eq_ignore_ascii_case("DomainAuthenticated") { "Domain".to_owned() } else { c.clone() })
        .collect();
    let used: Vec<bool> = profiles
        .iter()
        .filter(|(name, _)| wanted.iter().any(|w| w.eq_ignore_ascii_case(name)))
        .map(|(_, on)| *on)
        .collect();
    if used.is_empty() {
        Some(profiles.iter().all(|(_, on)| *on))
    } else {
        Some(used.iter().all(|on| *on))
    }
}

/// Salida de [`WINDOWS_SCRIPT`].
pub fn parse_windows(out: &str) -> Posture {
    let v: Value = serde_json::from_str(out.trim()).unwrap_or(Value::Null);
    let s = |k: &str| v.get(k).and_then(Value::as_str);
    let states: Vec<u32> = items(v.get("av")).into_iter().filter_map(|x| x.as_u64()).map(|x| x as u32).collect();
    let (antivirus_enabled, antivirus_up_to_date) = antivirus_state(&states);
    let profiles: Vec<(String, bool)> = items(v.get("fw"))
        .into_iter()
        .filter_map(|p| Some((p.get("Name")?.as_str()?.to_owned(), truthy(p.get("Enabled")?)?)))
        .collect();
    let active: Vec<String> = items(v.get("net"))
        .into_iter()
        .filter_map(|c| match c {
            Value::String(s) => Some(s.clone()),
            // NetworkCategory como número: 0 Public, 1 Private, 2 DomainAuthenticated.
            Value::Number(n) => ["Public", "Private", "DomainAuthenticated"].get(n.as_u64()? as usize).map(|s| (*s).to_owned()),
            _ => None,
        })
        .collect();
    Posture {
        os: "windows".into(),
        os_version: s("os_version").and_then(clean_version),
        hostname: s("hostname").and_then(|h| clean_text(h, 255)),
        serial_number: s("serial_number").and_then(|h| clean_text(h, 128)),
        disk_encrypted: v.get("bitlocker").and_then(Value::as_i64).map(|p| p == 1),
        antivirus_enabled,
        antivirus_up_to_date,
        firewall_enabled: firewall_state(&profiles, &active),
        local_networks: None,
        processes: None,
    }
}

/// Lee todo de una vez y lo devuelve como JSON. Cada parte puede faltar (sin permisos, sin
/// BitLocker en ediciones Home, sin Security Center en Windows Server).
pub const WINDOWS_SCRIPT: &str = r#"$ErrorActionPreference='SilentlyContinue'
$o=[ordered]@{}
$o.os_version=(Get-CimInstance Win32_OperatingSystem).Version
$o.hostname=$env:COMPUTERNAME
$o.serial_number=(Get-CimInstance Win32_BIOS).SerialNumber
$v=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftVolumeEncryption -ClassName Win32_EncryptableVolume -Filter "DriveLetter='$($env:SystemDrive)'"
if($v){$o.bitlocker=[int]$v.ProtectionStatus}
$o.av=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object {[int64]$_.productState})
$o.fw=@(Get-NetFirewallProfile | ForEach-Object {@{Name=[string]$_.Name;Enabled=[string]$_.Enabled}})
$o.net=@(Get-NetConnectionProfile | ForEach-Object {[string]$_.NetworkCategory})
$o | ConvertTo-Json -Compress -Depth 3"#;

/// Linux: versión del kernel, nombre y número de serie (este último solo si la app corre con
/// permisos de administrador). Cifrado, antivirus y firewall quedan sin dato.
pub fn linux_from(osrelease: &str, hostname: &str, serial: Option<&str>) -> Posture {
    Posture {
        os: "linux".into(),
        os_version: clean_version(osrelease),
        hostname: clean_text(hostname, 255),
        serial_number: serial.and_then(|s| clean_text(s, 128)),
        ..Posture::default()
    }
}

/// Tarea que lee la postura ahora y cada [`REFRESH`]; el controlador manda el último valor.
pub fn spawn_collector() -> tokio::sync::watch::Receiver<Option<Posture>> {
    let (tx, rx) = tokio::sync::watch::channel(None);
    tokio::spawn(async move {
        loop {
            let p = collect().await;
            if tx.send(Some(p)).is_err() {
                return; // nadie escucha: terminó la app
            }
            tokio::time::sleep(REFRESH).await;
        }
    });
    rx
}

/// Lee la postura de este equipo.
pub async fn collect() -> Posture {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = tokio::process::Command::new("powershell.exe");
        cmd.args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", WINDOWS_SCRIPT])
            .creation_flags(CREATE_NO_WINDOW)
            .kill_on_drop(true);
        let out = tokio::time::timeout(Duration::from_secs(60), cmd.output()).await;
        let text = match out {
            Ok(Ok(o)) => String::from_utf8_lossy(&o.stdout).into_owned(),
            _ => String::new(),
        };
        let mut p = parse_windows(&text);
        if p.hostname.is_none() {
            p.hostname = std::env::var("COMPUTERNAME").ok().and_then(|h| clean_text(&h, 255));
        }
        p
    }
    #[cfg(target_os = "linux")]
    {
        let read = |p: &str| std::fs::read_to_string(p).ok();
        linux_from(
            &read("/proc/sys/kernel/osrelease").unwrap_or_default(),
            &read("/proc/sys/kernel/hostname").unwrap_or_default(),
            read("/sys/class/dmi/id/product_serial").as_deref(),
        )
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        Posture { os: other_os(std::env::consts::OS).into(), ..Posture::default() }
    }
}

/// Nombre que entiende el servidor para un sistema sin colector propio.
#[cfg_attr(any(windows, target_os = "linux"), allow(dead_code))]
fn other_os(target_os: &str) -> &'static str {
    match target_os {
        "android" => "android",
        "macos" => "macos",
        "ios" => "ios",
        _ => "linux",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn systems_without_a_collector_report_their_own_name() {
        assert_eq!(other_os("android"), "android");
        assert_eq!(other_os("macos"), "macos");
        assert_eq!(other_os("ios"), "ios");
        assert_eq!(other_os("freebsd"), "linux");
    }

    #[test]
    fn versions_keep_numbers_and_dots() {
        assert_eq!(clean_version("6.8.0-45-generic\n").as_deref(), Some("6.8.0"));
        assert_eq!(clean_version("10.0.22631").as_deref(), Some("10.0.22631"));
        assert_eq!(clean_version("abc"), None);
    }

    #[test]
    fn antivirus_product_state() {
        // Defender prendido y al día (0x061100), prendido y desactualizado (0x061110), apagado (0x060100).
        assert_eq!(antivirus_state(&[0x0006_1100]), (Some(true), Some(true)));
        assert_eq!(antivirus_state(&[0x0006_1110]), (Some(true), Some(false)));
        assert_eq!(antivirus_state(&[0x0006_0100]), (Some(false), None));
        // Uno apagado y otro prendido al día: cumple.
        assert_eq!(antivirus_state(&[0x0006_0100, 0x0004_1000]), (Some(true), Some(true)));
        assert_eq!(antivirus_state(&[]), (None, None));
    }

    #[test]
    fn firewall_looks_at_the_profiles_in_use() {
        let p = |d, pr, pu| vec![("Domain".to_owned(), d), ("Private".to_owned(), pr), ("Public".to_owned(), pu)];
        assert_eq!(firewall_state(&p(false, true, false), &["Private".into()]), Some(true));
        assert_eq!(firewall_state(&p(true, true, false), &["Public".into()]), Some(false));
        assert_eq!(firewall_state(&p(true, false, true), &["DomainAuthenticated".into()]), Some(true));
        assert_eq!(firewall_state(&p(true, true, false), &[]), Some(false));
        // Dos redes en uso (Wi-Fi privada y una pública): las dos tienen que tener firewall.
        assert_eq!(firewall_state(&p(true, true, false), &["Private".into(), "Public".into()]), Some(false));
        assert_eq!(firewall_state(&[], &["Private".into()]), None);
    }

    #[test]
    fn parses_the_windows_script_output() {
        let out = r#"{"os_version":"10.0.22631","hostname":"ANA-NB","serial_number":"PF3ABC12 ","bitlocker":1,
            "av":[397568],"fw":[{"Name":"Domain","Enabled":"True"},{"Name":"Private","Enabled":"True"},
            {"Name":"Public","Enabled":"False"}],"net":"Private"}"#;
        let p = parse_windows(out);
        assert_eq!(p.os, "windows");
        assert_eq!(p.os_version.as_deref(), Some("10.0.22631"));
        assert_eq!(p.hostname.as_deref(), Some("ANA-NB"));
        assert_eq!(p.serial_number.as_deref(), Some("PF3ABC12"));
        assert_eq!(p.disk_encrypted, Some(true));
        assert_eq!((p.antivirus_enabled, p.antivirus_up_to_date), (Some(true), Some(true))); // 397568 = 0x061100
        assert_eq!(p.firewall_enabled, Some(true));
    }

    #[test]
    fn missing_parts_are_unknown() {
        // Windows Home sin BitLocker, Server sin Security Center, sin permisos para el firewall.
        let p = parse_windows(r#"{"os_version":"10.0.20348","hostname":"SRV","av":[],"fw":[],"net":[]}"#);
        assert_eq!((p.disk_encrypted, p.antivirus_enabled, p.firewall_enabled), (None, None, None));
        assert_eq!(parse_windows("basura").os_version, None);
        // BitLocker presente pero apagado.
        assert_eq!(parse_windows(r#"{"bitlocker":0}"#).disk_encrypted, Some(false));
    }

    #[test]
    fn linux_report() {
        let p = linux_from("6.8.0-45-generic\n", "ana-nb\n", Some("PF3ABC12\n"));
        assert_eq!(
            (p.os.as_str(), p.os_version.as_deref(), p.hostname.as_deref(), p.serial_number.as_deref()),
            ("linux", Some("6.8.0"), Some("ana-nb"), Some("PF3ABC12"))
        );
        assert_eq!(linux_from("", "", None).hostname, None);
    }

    fn addr(name: &str, ip: &str, prefix: u8) -> IfaceAddr {
        IfaceAddr { name: name.into(), ip: ip.parse().unwrap(), prefix }
    }

    #[test]
    fn local_networks_are_normalised_filtered_and_sorted() {
        let addrs = vec![
            addr("Wi-Fi", "192.168.1.23", 24),
            addr("Ethernet", "192.168.1.40", 24), // misma red: una sola vez
            addr("Ethernet", "10.20.30.40", 8),
            addr("Wi-Fi", "fd00::1234", 64),
            addr("lo", "127.0.0.1", 8),
            addr("lo", "::1", 128),
            addr("Wi-Fi", "169.254.10.1", 16),
            addr("Wi-Fi", "fe80::1", 64),
            addr("NETLOOM0", "100.79.0.6", 32), // túnel, por nombre (sin distinguir mayúsculas)
            addr("tun0", "100.79.0.7", 32),     // túnel en Android, por dirección
            addr("x", "0.0.0.0", 8),
            addr("x", "10.1.1.1", 0),           // prefijo 0: no es una red local
            addr("x", "10.1.1.1", 33),          // prefijo inválido
            addr("ppp0", "203.0.113.5", 32),
        ];
        let tunnel_ips = ["100.79.0.7".parse().unwrap()];
        assert_eq!(
            local_networks(&addrs, &["netloom0"], &tunnel_ips),
            vec!["10.0.0.0/8", "192.168.1.0/24", "203.0.113.5/32", "fd00::/64"]
        );
        assert!(local_networks(&[], &["netloom0"], &[]).is_empty());
    }

    #[test]
    fn local_networks_are_capped_at_32() {
        let addrs: Vec<IfaceAddr> = (0..50).map(|i| addr("eth", &format!("10.0.{i}.1"), 24)).collect();
        assert_eq!(local_networks(&addrs, &[], &[]).len(), MAX_LOCAL_NETWORKS);
    }

    #[test]
    fn mapped_ipv4_link_local_is_skipped() {
        assert!(local_networks(&[addr("x", "::ffff:169.254.1.1", 120)], &[], &[]).is_empty());
    }

    fn procs(list: &[(&str, Option<&str>)]) -> Vec<ProcInfo> {
        list.iter().map(|(n, p)| ProcInfo { names: vec![(*n).into()], path: p.map(Into::into) }).collect()
    }

    #[test]
    fn windows_matches_names_and_paths_without_case_and_exe() {
        let running = procs(&[
            ("CSFalconService.exe", Some(r"C:\Program Files\CrowdStrike\CSFalconService.exe")),
            ("MsMpEng.exe", None),
        ]);
        let wanted: Vec<String> = [
            "csfalconservice",
            "MSMPENG.EXE",
            r"c:\program files\crowdstrike\csfalconservice.exe",
            "C:/Program Files/CrowdStrike/CSFalconService.exe",
            r"C:\Other\CSFalconService.exe",
            "notepad.exe",
        ]
        .map(String::from)
        .to_vec();
        let m = match_processes(&wanted, &running, MatchRules::for_os("windows"));
        assert_eq!(m.len(), wanted.len(), "exactamente lo pedido");
        assert!(m["csfalconservice"]);
        assert!(m["MSMPENG.EXE"]);
        assert!(m[r"c:\program files\crowdstrike\csfalconservice.exe"]);
        assert!(m["C:/Program Files/CrowdStrike/CSFalconService.exe"]);
        assert!(!m[r"C:\Other\CSFalconService.exe"], "otra carpeta");
        assert!(!m["notepad.exe"]);
    }

    #[test]
    fn linux_matching_is_exact() {
        let running = procs(&[("falcon-sensor", Some("/opt/CrowdStrike/falcon-sensor"))]);
        let wanted: Vec<String> = ["falcon-sensor", "Falcon-Sensor", "/opt/CrowdStrike/falcon-sensor", "/opt/crowdstrike/falcon-sensor", "falcon-sensor.exe"]
            .map(String::from)
            .to_vec();
        let m = match_processes(&wanted, &running, MatchRules::for_os("linux"));
        assert!(m["falcon-sensor"]);
        assert!(!m["Falcon-Sensor"]);
        assert!(m["/opt/CrowdStrike/falcon-sensor"]);
        assert!(!m["/opt/crowdstrike/falcon-sensor"]);
        assert!(!m["falcon-sensor.exe"]);
    }

    #[test]
    fn a_name_also_matches_the_last_part_of_the_path() {
        // Linux corta `comm` en 15 caracteres; el nombre completo sale de la ruta.
        let running = procs(&[("elastic-endpoi", Some("/opt/Elastic/Endpoint/elastic-endpoint"))]);
        let m = match_processes(&["elastic-endpoint".into()], &running, MatchRules::for_os("linux"));
        assert!(m["elastic-endpoint"]);
    }

    #[test]
    fn process_answer_is_capped_at_64() {
        let wanted: Vec<String> = (0..80).map(|i| format!("p{i}")).collect();
        assert_eq!(match_processes(&wanted, &[], MatchRules::for_os("linux")).len(), MAX_PROCESSES);
    }

    #[test]
    fn wanted_list_keeps_exact_strings() {
        let v: Vec<Value> = serde_json::from_str(r#"["Agent.exe", " ", null, 3, "Agent.exe", "agent.exe"]"#).unwrap();
        assert_eq!(wanted_processes(&v), vec!["Agent.exe".to_string(), "agent.exe".to_string()]);
    }

    #[test]
    fn linux_proc_entries() {
        let p = linux_procs::from_parts(Some("falcon-sensor\n"), Some("/opt/CrowdStrike/falcon-sensor (deleted)"), Some(b"/opt/CrowdStrike/falcon-sensor\0-d\0"));
        assert_eq!(p.names, vec!["falcon-sensor".to_string(), "falcon-sensor".to_string()]);
        assert_eq!(p.path.as_deref(), Some("/opt/CrowdStrike/falcon-sensor"));
        // Sin permiso para leer `exe` (proceso de root): la ruta sale del primer argumento si es absoluta.
        let p = linux_procs::from_parts(Some("sshd"), None, Some(b"/usr/sbin/sshd\0-D\0"));
        assert_eq!(p.path.as_deref(), Some("/usr/sbin/sshd"));
        let p = linux_procs::from_parts(Some("bash"), None, Some(b"-bash\0"));
        assert_eq!(p.path, None);
        // Hilo del kernel: solo `comm`.
        assert_eq!(linux_procs::from_parts(Some("kworker/0:1"), None, Some(b"")).names, vec!["kworker/0:1".to_string()]);
    }

    #[test]
    fn linux_lists_its_own_process() {
        if !std::path::Path::new("/proc/self/comm").exists() {
            return;
        }
        let list = linux_procs::list(std::path::Path::new("/proc"));
        let me = std::fs::read_link("/proc/self/exe").unwrap();
        assert!(list.iter().any(|p| p.path.as_deref() == me.to_str()), "{me:?}");
    }

    #[test]
    fn new_fields_are_left_out_when_unknown() {
        let mut p = linux_from("6.8.0", "h", None);
        let v = serde_json::to_value(&p).unwrap();
        assert!(v.get("local_networks").is_none() && v.get("processes").is_none());
        p.local_networks = Some(vec!["192.168.1.0/24".into()]);
        p.processes = Some(BTreeMap::from([("agent".to_string(), true)]));
        let v = serde_json::to_value(&p).unwrap();
        assert_eq!(v["local_networks"], serde_json::json!(["192.168.1.0/24"]));
        assert_eq!(v["processes"], serde_json::json!({"agent": true}));
    }

    #[test]
    fn report_serializes_unknowns_as_null() {
        let v = serde_json::to_value(linux_from("6.8.0", "h", None)).unwrap();
        assert_eq!(v["disk_encrypted"], Value::Null);
        assert_eq!(v["os"], "linux");
    }
}
