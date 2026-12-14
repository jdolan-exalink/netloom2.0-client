//! Postura del equipo (NetLoom 2.0 `docs/CLIENT_API.md`, "Device posture"): lo que el equipo
//! informa de sí mismo en cada latido, y el nombre y número de serie con los que el servidor lo
//! busca en el MDM/EDR (`docs/MDM-EDR.md`).
//!
//! Se lee cada [`REFRESH`] en una tarea aparte (en Windows es PowerShell, tarda segundos) y el
//! latido manda el último valor. Lo que no se puede leer va como `null` ("sin dato").

use serde::Serialize;
use serde_json::Value;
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

    #[test]
    fn report_serializes_unknowns_as_null() {
        let v = serde_json::to_value(linux_from("6.8.0", "h", None)).unwrap();
        assert_eq!(v["disk_encrypted"], Value::Null);
        assert_eq!(v["os"], "linux");
    }
}
