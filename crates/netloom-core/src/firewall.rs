//! Reglas `inbound` del mesh aplicadas en el equipo (firewall local).
//!
//! Con el firewall del hub prendido, `GET /mesh` dice en `inbound` qué puede abrir cada par en
//! este equipo: todo (`all`) o una lista de `{protocol, port_start, port_end}`. Un enlace
//! directo no pasa por el hub, así que esas reglas las tiene que aplicar el equipo. Si las
//! aplica, lo dice con `firewall: true` en `POST /mesh/candidates` y el servidor puede armar
//! enlaces entre equipos con acceso parcial (sin eso, solo entre equipos con acceso total).
//!
//! Este módulo es puro: valida las reglas y arma el script para cada sistema.
//!
//! - **Linux:** una tabla nftables propia (`inet netloom_mesh`), cargada de una vez con
//!   `nft -f -` (atómico). Lo aplica `netloom-helper` (root). La cadena cuelga de `prerouting`
//!   con prioridad -150: después de conntrack (-200) y **antes del DNAT** (-100), así ve el
//!   puerto original y filtra también lo reenviado o publicado con DNAT (puertos de Docker, una
//!   LAN ruteada detrás del equipo). Un hook `input` solo vería lo que va al propio equipo.
//! - **Windows:** reglas de bloqueo del Firewall de Windows en el grupo «NetLoom mesh», limitadas
//!   a la interfaz del túnel y a la IP de cada par. El firewall es *stateful* (las respuestas
//!   a lo que abre este equipo pasan) y una regla de bloqueo gana a cualquier permiso.
//!
//! Solo se filtra lo que llega por la interfaz del túnel desde la IP de un par del mesh. El
//! resto (lo que viene por el hub) ya lo filtró el hub.

use crate::error::{Error, ErrorKind, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::net::IpAddr;

/// Tabla nftables de NetLoom (distinta de la del agente del servidor, `netloom`).
pub const NFT_TABLE: &str = "netloom_mesh";
/// Grupo de reglas del Firewall de Windows.
pub const WINDOWS_GROUP: &str = "NetLoom mesh";
/// Lo que el script de Windows imprime si el firewall está prendido para la red del túnel.
pub const WINDOWS_OK: &str = "NETLOOM_FW_OK";
/// Límites: lo que se acepta del servidor y por el socket del helper.
pub const MAX_PEERS: usize = 1024;
pub const MAX_RULES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Proto {
    Tcp,
    Udp,
}

impl Proto {
    fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// Un rango de puertos permitido (inclusivo).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PortRange {
    pub protocol: Proto,
    pub port_start: u16,
    pub port_end: u16,
}

/// Qué puede abrir un par en este equipo.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Access {
    All,
    /// Solo estos puertos; vacío = nada.
    Ports(Vec<PortRange>),
}

impl Access {
    pub fn is_all(&self) -> bool {
        matches!(self, Self::All)
    }

    /// `inbound` de `GET /mesh`. Sin el campo (servidor viejo o firewall del hub apagado): todo,
    /// como hace el agente. Las reglas inválidas o de otros protocolos se descartan: quedan
    /// cerradas, nunca se abre de más.
    pub fn from_json(v: Option<&Value>) -> Self {
        let Some(v) = v.filter(|v| v.is_object()) else { return Self::All };
        if v.get("all").and_then(Value::as_bool).unwrap_or(false) {
            return Self::All;
        }
        let mut out: Vec<PortRange> = v
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .take(MAX_RULES)
            .filter_map(|r| {
                let protocol = match r.get("protocol")?.as_str()?.to_ascii_lowercase().as_str() {
                    "tcp" => Proto::Tcp,
                    "udp" => Proto::Udp,
                    _ => return None,
                };
                let a = u16::try_from(r.get("port_start")?.as_u64()?).ok()?;
                let b = u16::try_from(r.get("port_end")?.as_u64()?).ok()?;
                (1 <= a && a <= b).then_some(PortRange { protocol, port_start: a, port_end: b })
            })
            .collect();
        out.sort();
        out.dedup();
        Self::Ports(out)
    }
}

/// Lo que puede abrir en este equipo un par del mesh, identificado por su IP del túnel.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct InboundRule {
    pub tunnel_ip: IpAddr,
    pub access: Access,
}

/// Ordena y deja una regla por IP (si se repite, gana la más restrictiva: la primera cerrada).
pub fn normalize(mut rules: Vec<InboundRule>) -> Vec<InboundRule> {
    rules.sort_by(|a, b| a.tunnel_ip.cmp(&b.tunnel_ip).then(a.access.is_all().cmp(&b.access.is_all())));
    rules.dedup_by(|later, first| later.tunnel_ip == first.tunnel_ip);
    rules.truncate(MAX_PEERS);
    rules
}

/// Rangos de puertos que **no** están en `allowed` (para las reglas de bloqueo de Windows).
pub fn complement(allowed: &[(u16, u16)]) -> Vec<(u16, u16)> {
    let mut sorted: Vec<(u16, u16)> = allowed.iter().copied().filter(|(a, b)| *a >= 1 && a <= b).collect();
    sorted.sort();
    let mut out = Vec::new();
    let mut next: u32 = 1; // primer puerto todavía no cubierto
    for (a, b) in sorted {
        if u32::from(a) > next {
            out.push((next as u16, a - 1));
        }
        next = next.max(u32::from(b) + 1);
    }
    if next <= 65535 {
        out.push((next as u16, 65535));
    }
    out
}

fn ports_text(a: u16, b: u16) -> String {
    if a == b {
        a.to_string()
    } else {
        format!("{a}-{b}")
    }
}

/// Script de nftables (`nft -f -`): reemplaza la tabla entera de una vez.
pub fn nft_script(iface: &str, rules: &[InboundRule]) -> String {
    let mut lines = vec![format!("    iifname \"{iface}\" ct state established,related accept")];
    for r in normalize(rules.to_vec()) {
        let fam = if r.tunnel_ip.is_ipv4() { "ip" } else { "ip6" };
        let src = format!("iifname \"{iface}\" {fam} saddr {}", r.tunnel_ip);
        match &r.access {
            Access::All => lines.push(format!("    {src} accept")),
            Access::Ports(ports) => {
                for p in ports {
                    lines.push(format!("    {src} {} dport {} accept", p.protocol.as_str(), ports_text(p.port_start, p.port_end)));
                }
                lines.push(format!("    {src} drop"));
            }
        }
    }
    format!(
        "table inet {NFT_TABLE} {{}}\n\
         delete table inet {NFT_TABLE}\n\
         table inet {NFT_TABLE} {{\n\
         \x20 chain prerouting {{\n\
         \x20   type filter hook prerouting priority -150; policy accept;\n\
         {}\n\
         \x20 }}\n\
         }}\n",
        lines.join("\n")
    )
}

/// Argumentos de `nft` para borrar la tabla (al desconectar).
pub fn nft_teardown_args() -> [&'static str; 4] {
    ["delete", "table", "inet", NFT_TABLE]
}

/// Nombre de la regla marca (deshabilitada, no filtra nada): dice que las reglas siguen ahí.
pub const WINDOWS_MARK: &str = "NetLoom mesh marca";
/// Largo máximo de cada script de Windows. Va en `-EncodedCommand` (UTF-16LE en base64, ~2,7
/// veces más largo) y la línea de comandos de Windows admite 32767 caracteres.
pub const WINDOWS_CHUNK: usize = 8000;

/// Líneas de PowerShell que crean las reglas de bloqueo: por cada par con acceso parcial,
/// bloqueo de los puertos TCP/UDP **no** permitidos y de ICMP; si no tiene nada, de todo.
/// Todos los valores van validados (IPs, números): nada del servidor entra como texto libre.
///
/// Otros protocolos IP (GRE, ESP, SCTP…) de un par con acceso parcial **no** se bloquean: el
/// Firewall de Windows no admite «cualquier protocolo menos TCP/UDP/ICMP» y una regla de
/// bloqueo con `-Protocol Any` taparía también los puertos permitidos. Quedan como los deje
/// el firewall de Windows (que por defecto no deja entrar conexiones sin una regla que lo permita).
fn windows_rule_lines(iface: &str, rules: &[InboundRule]) -> Vec<String> {
    let group = WINDOWS_GROUP;
    let mut out = Vec::new();
    for r in normalize(rules.to_vec()) {
        let Access::Ports(ports) = &r.access else { continue };
        let ip = r.tunnel_ip;
        let common = format!("-Group '{group}' -Direction Inbound -Action Block -InterfaceAlias '{iface}' -RemoteAddress {ip}");
        if ports.is_empty() {
            out.push(format!("New-NetFirewallRule -DisplayName 'NetLoom mesh {ip}' {common} -Protocol Any | Out-Null"));
            continue;
        }
        for proto in [Proto::Tcp, Proto::Udp] {
            let allowed: Vec<(u16, u16)> = ports.iter().filter(|p| p.protocol == proto).map(|p| (p.port_start, p.port_end)).collect();
            let blocked = complement(&allowed);
            if blocked.is_empty() {
                continue;
            }
            let list = blocked.iter().map(|(a, b)| format!("'{}'", ports_text(*a, *b))).collect::<Vec<_>>().join(",");
            let name = proto.as_str().to_ascii_uppercase();
            out.push(format!("New-NetFirewallRule -DisplayName 'NetLoom mesh {ip} {name}' {common} -Protocol {name} -LocalPort {list} | Out-Null"));
        }
        let icmp = if ip.is_ipv4() { "ICMPv4" } else { "ICMPv6" };
        out.push(format!("New-NetFirewallRule -DisplayName 'NetLoom mesh {ip} {icmp}' {common} -Protocol {icmp} | Out-Null"));
    }
    out
}

/// Scripts de PowerShell para el Firewall de Windows, cada uno de a lo sumo [`WINDOWS_CHUNK`]
/// caracteres, para correr en orden con `-EncodedCommand` (nada se escribe en disco). El primero
/// borra el grupo y crea la regla marca; el último dice si el firewall está prendido para la red
/// del túnel (si está apagado las reglas no hacen nada y no hay que decir que se filtra).
pub fn windows_scripts(iface: &str, rules: &[InboundRule]) -> Vec<String> {
    let head = "$ErrorActionPreference = 'Stop'\n";
    let group = WINDOWS_GROUP;
    let mut first = String::from(head);
    first.push_str(&format!("Remove-NetFirewallRule -Group '{group}' -ErrorAction SilentlyContinue\n"));
    first.push_str(&format!(
        "New-NetFirewallRule -DisplayName '{WINDOWS_MARK}' -Group '{group}' -Direction Inbound -Action Block -Enabled False -InterfaceAlias '{iface}' -RemoteAddress 192.0.2.1 | Out-Null\n"
    ));
    let mut chunks = vec![first];
    for line in windows_rule_lines(iface, rules) {
        let cur = chunks.last_mut().expect("hay uno");
        if cur.len() + line.len() + 1 > WINDOWS_CHUNK {
            chunks.push(format!("{head}{line}\n"));
        } else {
            cur.push_str(&line);
            cur.push('\n');
        }
    }
    let check = format!(
        "$cat = (Get-NetConnectionProfile -InterfaceAlias '{iface}' -ErrorAction SilentlyContinue).NetworkCategory\n\
         $names = if ($cat) {{ @(\"$cat\" -replace 'DomainAuthenticated','Domain') }} else {{ @('Domain','Private','Public') }}\n\
         if (@(Get-NetFirewallProfile -Name $names | Where-Object {{ -not $_.Enabled }}).Count -eq 0) {{ '{WINDOWS_OK}' }} else {{ 'NETLOOM_FW_OFF' }}\n"
    );
    let cur = chunks.last_mut().expect("hay uno");
    if cur.len() + check.len() > WINDOWS_CHUNK {
        chunks.push(format!("{head}{check}"));
    } else {
        cur.push_str(&check);
    }
    chunks
}

/// Script que dice si las reglas del mesh siguen en el Firewall de Windows (la regla marca).
pub fn windows_present_script() -> String {
    format!("if (Get-NetFirewallRule -DisplayName '{WINDOWS_MARK}' -ErrorAction SilentlyContinue) {{ '{WINDOWS_OK}' }} else {{ 'NETLOOM_FW_MISSING' }}\n")
}

/// Script de Windows para quitar todas las reglas de NetLoom. Falla si quedan reglas.
pub fn windows_teardown_script() -> String {
    format!(
        "Remove-NetFirewallRule -Group '{WINDOWS_GROUP}' -ErrorAction SilentlyContinue\n\
         if (Get-NetFirewallRule -Group '{WINDOWS_GROUP}' -ErrorAction SilentlyContinue) {{ exit 1 }}\n"
    )
}

/// `-EncodedCommand` de PowerShell: el script en UTF-16LE y base64.
pub fn powershell_encoded(script: &str) -> String {
    use base64::Engine as _;
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// Reglas como cruzan el socket del helper de Linux; se validan al llegar.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireInbound {
    pub tunnel_ip: String,
    pub all: bool,
    #[serde(default)]
    pub rules: Vec<PortRange>,
}

pub fn to_wire(rules: &[InboundRule]) -> Vec<WireInbound> {
    rules
        .iter()
        .map(|r| WireInbound {
            tunnel_ip: r.tunnel_ip.to_string(),
            all: r.access.is_all(),
            rules: match &r.access {
                Access::All => Vec::new(),
                Access::Ports(p) => p.clone(),
            },
        })
        .collect()
}

pub fn from_wire(w: &[WireInbound]) -> Result<Vec<InboundRule>> {
    let bad = |m: String| Error::new(ErrorKind::InvalidConfig, m);
    if w.len() > MAX_PEERS {
        return Err(bad(format!("inbound: demasiados pares ({})", w.len())));
    }
    let mut out = Vec::with_capacity(w.len());
    for r in w {
        let ip: IpAddr = r.tunnel_ip.parse().map_err(|_| bad("inbound: tunnel_ip no es una IP".into()))?;
        if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return Err(bad(format!("inbound: IP no válida: {ip}")));
        }
        if r.rules.len() > MAX_RULES {
            return Err(bad("inbound: demasiadas reglas".into()));
        }
        if r.rules.iter().any(|p| p.port_start == 0 || p.port_start > p.port_end) {
            return Err(bad("inbound: rango de puertos inválido".into()));
        }
        let access = if r.all { Access::All } else { Access::Ports(r.rules.clone()) };
        out.push(InboundRule { tunnel_ip: ip, access });
    }
    Ok(normalize(out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tcp(a: u16, b: u16) -> PortRange {
        PortRange { protocol: Proto::Tcp, port_start: a, port_end: b }
    }

    #[test]
    fn inbound_from_the_server() {
        assert_eq!(Access::from_json(None), Access::All);
        assert_eq!(Access::from_json(Some(&json!({"all": true, "rules": []}))), Access::All);
        assert_eq!(Access::from_json(Some(&json!({"all": false, "rules": []}))), Access::Ports(vec![]));
        let a = Access::from_json(Some(&json!({"all": false, "rules": [
            {"protocol": "tcp", "port_start": 443, "port_end": 443},
            {"protocol": "TCP", "port_start": 22, "port_end": 22},
            {"protocol": "udp", "port_start": 5000, "port_end": 5010},
            {"protocol": "icmp", "port_start": 1, "port_end": 1},
            {"protocol": "tcp", "port_start": 0, "port_end": 10},
            {"protocol": "tcp", "port_start": 90, "port_end": 80},
            {"protocol": "tcp", "port_start": 1, "port_end": 70000},
            {"protocol": "tcp", "port_start": "22", "port_end": 22},
            {"protocol": "tcp", "port_start": 22, "port_end": 22}
        ]})));
        assert_eq!(
            a,
            Access::Ports(vec![tcp(22, 22), tcp(443, 443), PortRange { protocol: Proto::Udp, port_start: 5000, port_end: 5010 }])
        );
    }

    fn rules() -> Vec<InboundRule> {
        vec![
            InboundRule { tunnel_ip: "100.169.0.9".parse().unwrap(), access: Access::Ports(vec![tcp(22, 22), tcp(8000, 8080)]) },
            InboundRule { tunnel_ip: "100.169.0.3".parse().unwrap(), access: Access::All },
            InboundRule { tunnel_ip: "fd00::5".parse().unwrap(), access: Access::Ports(vec![]) },
        ]
    }

    #[test]
    fn nftables_ruleset() {
        let s = nft_script("netloom0", &rules());
        assert_eq!(
            s,
            "table inet netloom_mesh {}\n\
             delete table inet netloom_mesh\n\
             table inet netloom_mesh {\n\
             \x20 chain prerouting {\n\
             \x20   type filter hook prerouting priority -150; policy accept;\n\
             \x20   iifname \"netloom0\" ct state established,related accept\n\
             \x20   iifname \"netloom0\" ip saddr 100.169.0.3 accept\n\
             \x20   iifname \"netloom0\" ip saddr 100.169.0.9 tcp dport 22 accept\n\
             \x20   iifname \"netloom0\" ip saddr 100.169.0.9 tcp dport 8000-8080 accept\n\
             \x20   iifname \"netloom0\" ip saddr 100.169.0.9 drop\n\
             \x20   iifname \"netloom0\" ip6 saddr fd00::5 drop\n\
             \x20 }\n\
             }\n"
        );
        // Sin pares: la tabla queda, vacía (no filtra nada).
        assert!(!nft_script("netloom0", &[]).contains("saddr"));
        // Antes del DNAT (-100) y después de conntrack (-200): filtra también lo reenviado y
        // los puertos publicados con DNAT, mirando el puerto original.
        assert!(s.contains("type filter hook prerouting priority -150;"));
        // Cada regla que acepta o descarta está atada a la interfaz del túnel y a la IP de un
        // par (o es la de conexiones ya abiertas): nada de otra interfaz ni del hub se toca.
        for line in s.lines().filter(|l| (l.contains(" accept") || l.contains(" drop")) && !l.contains("policy")) {
            assert!(line.trim_start().starts_with("iifname \"netloom0\" "), "{line}");
            assert!(line.contains(" saddr ") || line.contains("ct state established,related accept"), "{line}");
        }
    }

    #[test]
    fn repeated_ip_keeps_the_closed_rule() {
        let ip: IpAddr = "100.169.0.9".parse().unwrap();
        let r = normalize(vec![
            InboundRule { tunnel_ip: ip, access: Access::All },
            InboundRule { tunnel_ip: ip, access: Access::Ports(vec![tcp(22, 22)]) },
        ]);
        assert_eq!(r, vec![InboundRule { tunnel_ip: ip, access: Access::Ports(vec![tcp(22, 22)]) }]);
    }

    #[test]
    fn complement_of_port_ranges() {
        assert_eq!(complement(&[]), vec![(1, 65535)]);
        assert_eq!(complement(&[(22, 22)]), vec![(1, 21), (23, 65535)]);
        assert_eq!(complement(&[(1, 100), (50, 200), (65535, 65535)]), vec![(201, 65534)]);
        assert_eq!(complement(&[(1, 65535)]), vec![]);
        assert_eq!(complement(&[(80, 80), (443, 443)]), vec![(1, 79), (81, 442), (444, 65535)]);
    }

    #[test]
    fn windows_firewall_script() {
        let chunks = windows_scripts("netloom0", &rules());
        assert_eq!(chunks.len(), 1);
        let s = chunks[0].clone();
        assert!(s.starts_with("$ErrorActionPreference = 'Stop'\nRemove-NetFirewallRule -Group 'NetLoom mesh'"));
        // Acceso total: sin reglas.
        assert!(!s.contains("100.169.0.3"));
        let common = "-Group 'NetLoom mesh' -Direction Inbound -Action Block -InterfaceAlias 'netloom0'";
        assert!(s.contains(&format!(
            "New-NetFirewallRule -DisplayName 'NetLoom mesh 100.169.0.9 TCP' {common} -RemoteAddress 100.169.0.9 -Protocol TCP -LocalPort '1-21','23-7999','8081-65535' | Out-Null\n"
        )));
        assert!(s.contains(&format!(
            "New-NetFirewallRule -DisplayName 'NetLoom mesh 100.169.0.9 UDP' {common} -RemoteAddress 100.169.0.9 -Protocol UDP -LocalPort '1-65535' | Out-Null\n"
        )));
        assert!(s.contains("-RemoteAddress 100.169.0.9 -Protocol ICMPv4"));
        // Sin nada permitido: un bloqueo de todo.
        assert!(s.contains(&format!("{common} -RemoteAddress fd00::5 -Protocol Any | Out-Null\n")));
        assert!(s.trim_end().ends_with("{ 'NETLOOM_FW_OK' } else { 'NETLOOM_FW_OFF' }"));
        assert!(s.contains("New-NetFirewallRule -DisplayName 'NetLoom mesh marca' -Group 'NetLoom mesh'"));
        assert!(s.contains("-Enabled False"));
        assert!(windows_teardown_script().contains("Remove-NetFirewallRule -Group 'NetLoom mesh'"));
        assert!(windows_present_script().contains("'NetLoom mesh marca'"));
    }

    #[test]
    fn windows_scripts_fit_the_command_line() {
        use base64::Engine as _;
        // 300 pares con acceso parcial: varios scripts, todos dentro del límite de Windows.
        let many: Vec<InboundRule> = (0..300u32)
            .map(|i| InboundRule {
                tunnel_ip: std::net::Ipv4Addr::from(0x64A9_0000 + i + 1).into(),
                access: Access::Ports(vec![tcp(22, 22), tcp(443, 443)]),
            })
            .collect();
        let chunks = windows_scripts("netloom0", &many);
        assert!(chunks.len() > 1);
        for c in &chunks {
            assert!(c.len() <= WINDOWS_CHUNK, "{}", c.len());
            assert!(c.starts_with("$ErrorActionPreference = 'Stop'
"));
            let encoded = powershell_encoded(c);
            assert!(encoded.len() + 100 < 32767, "{}", encoded.len());
        }
        // El primero borra el grupo; el último dice si el firewall está prendido; cada par entra entero.
        assert!(chunks[0].contains("Remove-NetFirewallRule"));
        assert!(chunks.last().unwrap().contains("NETLOOM_FW_OK"));
        assert_eq!(chunks.iter().map(|c| c.matches("New-NetFirewallRule -DisplayName 'NetLoom mesh 100.").count()).sum::<usize>(), 300 * 3);
        // UTF-16LE en base64, lo que espera -EncodedCommand.
        let raw = base64::engine::general_purpose::STANDARD.decode(powershell_encoded("dir ñ")).unwrap();
        assert_eq!(raw, [b'd', 0, b'i', 0, b'r', 0, b' ', 0, 0xF1, 0]);
    }

    #[test]
    fn rules_cross_the_helper_validated() {
        let wire = to_wire(&rules());
        let back = from_wire(&serde_json::from_str::<Vec<WireInbound>>(&serde_json::to_string(&wire).unwrap()).unwrap()).unwrap();
        assert_eq!(back, normalize(rules()));
        for bad in [
            json!([{"tunnel_ip": "100.169.0.9; flush ruleset", "all": true}]),
            json!([{"tunnel_ip": "127.0.0.1", "all": true}]),
            json!([{"tunnel_ip": "0.0.0.0", "all": true}]),
            json!([{"tunnel_ip": "100.169.0.9", "all": false, "rules": [{"protocol": "tcp", "port_start": 0, "port_end": 5}]}]),
            json!([{"tunnel_ip": "100.169.0.9", "all": false, "rules": [{"protocol": "tcp", "port_start": 9, "port_end": 5}]}]),
        ] {
            let parsed: std::result::Result<Vec<WireInbound>, _> = serde_json::from_value(bad.clone());
            assert!(parsed.map(|w| from_wire(&w).is_err()).unwrap_or(true), "aceptó {bad}");
        }
        // Un protocolo que no es tcp/udp ni siquiera se deserializa.
        assert!(serde_json::from_value::<Vec<WireInbound>>(json!([{"tunnel_ip": "100.169.0.9", "all": false,
            "rules": [{"protocol": "icmp", "port_start": 1, "port_end": 1}]}])).is_err());
    }
}
