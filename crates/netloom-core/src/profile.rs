//! Nodos (perfiles de servidor) y ajustes de la app. No contienen secretos:
//! contraseñas y tokens van al almacén del sistema ([`crate::secrets`]).

use crate::error::{Error, ErrorKind, Result};
use crate::routing::RoutingPolicy;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

/// Cómo se valida el certificado HTTPS del servidor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum TlsMode {
    /// Validación normal contra las CA del sistema.
    #[default]
    Verify,
    /// Certificado autofirmado: se acepta solo si su SHA-256 coincide con la huella fijada.
    Pinned { sha256: String },
    /// Sin validación. Solo para pruebas: la UI lo muestra como inseguro.
    Insecure,
}

/// Normaliza una huella `AA:BB:..` o `aabb..` a hex en minúsculas sin separadores.
pub fn normalize_fingerprint(s: &str) -> Result<String> {
    let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_lowercase();
    let only_valid = s.chars().all(|c| c.is_ascii_hexdigit() || c == ':' || c.is_whitespace());
    if !only_valid || hex.len() != 64 {
        return Err(Error::new(
            ErrorKind::Profile,
            "La huella SHA-256 debe tener 64 caracteres hexadecimales (con o sin ':').",
        ));
    }
    Ok(hex)
}

/// Cómo valida el servidor las credenciales (`auth_method` de `POST /login` en NetLoom 2.0).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum AuthMethod {
    /// El servidor prueba Active Directory y, si falla, la base local.
    #[default]
    Auto,
    /// Solo Active Directory (acepta `DOMINIO\usuario`).
    Ad,
    /// Solo usuarios locales de NetLoom.
    Local,
}

impl AuthMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            AuthMethod::Auto => "auto",
            AuthMethod::Ad => "ad",
            AuthMethod::Local => "local",
        }
    }
}

fn yes() -> bool {
    true
}

fn default_mesh_port() -> u16 {
    crate::mesh::DEFAULT_LISTEN_PORT
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub id: Uuid,
    pub name: String,
    pub base_url: String,
    pub username: String,
    #[serde(default)]
    pub device_name: String,
    #[serde(default)]
    pub tls: TlsMode,
    /// Permitir `http://`. La contraseña viaja sin cifrar, por eso es opt-in explícito.
    #[serde(default)]
    pub allow_plain_http: bool,
    #[serde(default = "RoutingPolicy::split_default")]
    pub routing: RoutingPolicy,
    /// Forzar un puerto WireGuard distinto al que manda el servidor.
    #[serde(default)]
    pub wg_port_override: Option<u16>,
    /// Forzar el MTU del túnel. `None` = el del servidor, o [`DEFAULT_MTU`] si no manda.
    #[serde(default)]
    pub mtu_override: Option<u16>,
    #[serde(default)]
    pub auth_method: AuthMethod,
    /// Participar del mesh si el servidor lo tiene activo (enlaces directos entre equipos).
    #[serde(default = "yes")]
    pub mesh: bool,
    /// Puerto UDP local fijo para WireGuard cuando el mesh está activo.
    #[serde(default = "default_mesh_port")]
    pub mesh_listen_port: u16,
}

/// Puerto HTTPS de la API de clientes de NetLoom 2.0.
pub const DEFAULT_API_PORT: u16 = 7772;

/// MTU cuando ni el nodo ni el servidor indican uno.
///
/// WireGuard para Windows usa 1420 por defecto, que con PPPoE (1492) o enlaces
/// con encapsulado extra deja pasar paquetes que después se fragmentan o se pierden.
/// Se nota en sesiones con pantallas grandes (AS400/5250, RDP): conecta pero se cuelga.
/// 1380 deja margen para PPPoE y para la mayoría de los enlaces móviles.
pub const DEFAULT_MTU: u16 = 1380;

/// Rango aceptado para el MTU del túnel (576 es el mínimo de IPv4, 1280 el de IPv6).
pub const MTU_RANGE: std::ops::RangeInclusive<u16> = 576..=1500;

/// MTU efectivo: el del nodo manda sobre el del servidor, y si no hay ninguno, [`DEFAULT_MTU`].
pub fn effective_mtu(profile_override: Option<u16>, server: Option<u16>) -> u16 {
    profile_override.or(server).unwrap_or(DEFAULT_MTU)
}

impl Profile {
    pub fn new(name: impl Into<String>, base_url: impl Into<String>, username: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            base_url: base_url.into(),
            username: username.into(),
            device_name: default_device_name(),
            tls: TlsMode::Verify,
            allow_plain_http: false,
            routing: RoutingPolicy::split_default(),
            wg_port_override: None,
            mtu_override: None,
            auth_method: AuthMethod::Auto,
            mesh: true,
            mesh_listen_port: crate::mesh::DEFAULT_LISTEN_PORT,
        }
    }

    /// Valida y normaliza. Se llama antes de guardar.
    pub fn validated(mut self) -> Result<Self> {
        let err = |m: &str| Error::new(ErrorKind::Profile, m);
        self.name = self.name.trim().to_owned();
        self.username = self.username.trim().to_owned();
        self.device_name = self.device_name.trim().to_owned();
        if self.name.is_empty() {
            return Err(err("El nombre del nodo es obligatorio."));
        }
        if self.username.is_empty() {
            return Err(err("El usuario es obligatorio."));
        }
        if self.device_name.is_empty() {
            self.device_name = default_device_name();
        }
        let raw = self.base_url.trim();
        let with_scheme = if raw.contains("://") { raw.to_owned() } else { format!("https://{raw}") };
        let mut url = Url::parse(&with_scheme).map_err(|_| err("La URL del servidor no es válida."))?;
        // NetLoom 2.0 sirve la API de clientes en HTTPS 7772: si no se indica puerto, se usa ese.
        let with_scheme = if url.scheme() == "https" && url.port().is_none() && !raw.contains("://") {
            let _ = url.set_port(Some(DEFAULT_API_PORT));
            url.as_str().trim_end_matches('/').to_owned()
        } else {
            with_scheme
        };
        match url.scheme() {
            "https" => {}
            "http" if self.allow_plain_http => {}
            "http" => {
                return Err(err(
                    "La URL usa http://: la contraseña viajaría sin cifrar. Usá https:// o activá 'Permitir HTTP sin cifrar'.",
                ))
            }
            _ => return Err(err("La URL debe empezar con https://")),
        }
        if let Some(m) = self.mtu_override {
            if !MTU_RANGE.contains(&m) {
                return Err(err("El MTU tiene que estar entre 576 y 1500."));
            }
        }
        if self.mesh_listen_port < 1024 {
            return Err(err("El puerto local del mesh tiene que estar entre 1024 y 65535."));
        }
        if url.host_str().is_none() {
            return Err(err("La URL del servidor no tiene host."));
        }
        self.base_url = with_scheme.trim_end_matches('/').to_owned();
        if let TlsMode::Pinned { sha256 } = &self.tls {
            self.tls = TlsMode::Pinned { sha256: normalize_fingerprint(sha256)? };
        }
        Ok(self)
    }

    pub fn is_plain_http(&self) -> bool {
        self.base_url.starts_with("http://")
    }
}

pub fn default_device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "NETLoom".into())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Theme {
    #[default]
    System,
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub auto_connect: bool,
    pub start_on_boot: bool,
    pub theme: Theme,
    /// Reconectar solo si el túnel se cae (handshake vencido o red cambiada).
    pub auto_reconnect: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self { auto_connect: false, start_on_boot: false, theme: Theme::System, auto_reconnect: true }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adds_https_and_trims() {
        let p = Profile::new(" Oficina ", "vpn.example.com:7772/", "ana").validated().unwrap();
        assert_eq!(p.base_url, "https://vpn.example.com:7772");
        assert_eq!(p.name, "Oficina");
    }

    #[test]
    fn host_without_port_uses_7772() {
        let p = Profile::new("x", "vpn.example.com", "ana").validated().unwrap();
        assert_eq!(p.base_url, "https://vpn.example.com:7772");
        let p = Profile::new("x", "https://vpn.example.com", "ana").validated().unwrap();
        assert_eq!(p.base_url, "https://vpn.example.com", "una URL completa se respeta");
    }

    #[test]
    fn old_profiles_load_with_2_0_defaults() {
        let json = r#"{"id":"6f1c1f5e-8f55-4a4e-9a40-2a0c0d1b7f11","name":"x","base_url":"https://h:7772","username":"u"}"#;
        let p: Profile = serde_json::from_str(json).unwrap();
        assert_eq!(p.auth_method, AuthMethod::Auto);
        assert!(p.mesh);
        assert_eq!(p.mesh_listen_port, 51821);
    }

    #[test]
    fn rejects_http_unless_opted_in() {
        let p = Profile::new("x", "http://10.0.0.1:7771", "ana");
        assert_eq!(p.clone().validated().unwrap_err().kind, ErrorKind::Profile);
        let ok = Profile { allow_plain_http: true, ..p }.validated().unwrap();
        assert!(ok.is_plain_http());
    }

    #[test]
    fn normalizes_fingerprint() {
        let fp = "AB:".repeat(31) + "AB";
        let p = Profile { tls: TlsMode::Pinned { sha256: fp }, ..Profile::new("x", "h", "u") };
        let p = p.validated().unwrap();
        assert_eq!(p.tls, TlsMode::Pinned { sha256: "ab".repeat(32) });
        assert!(normalize_fingerprint("zz").is_err());
    }

    #[test]
    fn mtu_override_validado_y_prioridad() {
        let p = Profile::new("x", "https://h", "u");
        assert!(Profile { mtu_override: Some(1280), ..p.clone() }.validated().is_ok());
        assert!(Profile { mtu_override: Some(9000), ..p.clone() }.validated().is_err());
        assert!(Profile { mtu_override: Some(100), ..p }.validated().is_err());
        assert_eq!(effective_mtu(Some(1280), Some(1420)), 1280);
        assert_eq!(effective_mtu(None, Some(1420)), 1420);
        assert_eq!(effective_mtu(None, None), DEFAULT_MTU);
    }
}
