//! Cliente del plano de control de NETLoom (`/api/v1/client/*`).
//!
//! Diferencias con el cliente anterior:
//! - Nunca baja de HTTPS a HTTP por su cuenta.
//! - Certificados autofirmados se aceptan por huella SHA-256 fijada, no "ignorando SSL".
//! - El token se reutiliza hasta que vence; solo se hace login de nuevo si hace falta.
//! - Los errores se clasifican por código HTTP y tipo, no buscando texto.

use crate::error::{Error, ErrorKind, Result};
use crate::mesh::MeshPlan;
use crate::profile::{AuthMethod, Profile, TlsMode};
use crate::secret::Secret;
use async_trait::async_trait;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

/// Sesión autenticada.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub access_token: Secret,
    pub expires_at: DateTime<Utc>,
    pub peer_id: Option<String>,
    /// Cuándo vence la sesión del equipo en el servidor («vencimiento de sesión»); `None` si
    /// no vence o el servidor no lo informa. No es el vencimiento del token.
    #[serde(default)]
    pub session_expires_at: Option<DateTime<Utc>>,
    /// Refresh token de `/login`, `/refresh` o `/enroll` (2.1). Con él se renueva el access token
    /// en `POST /refresh` sin volver a mandar la contraseña. Es de un solo uso: cada `/refresh`
    /// devuelve uno nuevo. Las sesiones guardadas por versiones anteriores no lo tienen.
    #[serde(default)]
    pub refresh_token: Option<Secret>,
}

impl Session {
    /// Válida si le queda al menos un minuto.
    pub fn is_fresh(&self, now: DateTime<Utc>) -> bool {
        self.expires_at - Duration::seconds(60) > now
    }
}

#[derive(Debug, Clone, Default)]
pub struct Delta {
    pub has_changes: bool,
    pub current_revision: Option<i64>,
    /// La sesión del equipo venció (si el servidor lo informa acá).
    pub session_expired: bool,
}

/// Respuesta del latido (`POST /status`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HeartbeatReply {
    /// La sesión del equipo venció: hay que bajar el túnel y pedir un login nuevo.
    pub session_expired: bool,
    /// Procesos que pide el servidor (`posture.processes`); `None` si no los manda.
    pub processes: Option<Vec<String>>,
}

impl HeartbeatReply {
    pub fn from_json(v: &Value) -> Self {
        Self { session_expired: flag(v, "session_expired"), processes: posture_processes(v) }
    }
}

/// Lo que `GET /config` dice además del túnel: vencimiento de la sesión y procesos a buscar.
/// Un servidor viejo no manda nada de esto: no vence y no pide procesos.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigFlags {
    pub session_expired: bool,
    pub session_expires_at: Option<DateTime<Utc>>,
    pub processes: Option<Vec<String>>,
}

impl ConfigFlags {
    pub fn from_json(v: &Value) -> Self {
        Self {
            session_expired: flag(v, "session_expired"),
            session_expires_at: v.get("session_expires_at").and_then(parse_time),
            processes: posture_processes(v),
        }
    }
}

fn flag(v: &Value, key: &str) -> bool {
    v.get(key).and_then(Value::as_bool).unwrap_or(false)
}

/// `posture.processes`, saneado ([`crate::posture::wanted_processes`]).
fn posture_processes(v: &Value) -> Option<Vec<String>> {
    let list = v.get("posture")?.get("processes")?.as_array()?;
    Some(crate::posture::wanted_processes(list))
}

/// Fecha ISO 8601 del servidor. Sin zona horaria se toma como UTC.
pub fn parse_time(v: &Value) -> Option<DateTime<Utc>> {
    let s = v.as_str()?.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f").ok().map(|n| n.and_utc())
}

/// Mensaje cuando el servidor dio por vencida la sesión del equipo.
pub const SESSION_EXPIRED_MESSAGE: &str = "Tu sesión venció, volvé a iniciar sesión.";

/// El detalle de un 401 dice que venció la sesión del equipo (`/refresh`: «Device session
/// expired: sign in again»), no que el token o la contraseña estén mal.
fn is_session_expired_detail(detail: &str) -> bool {
    detail.to_ascii_lowercase().contains("session expired")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelStatus {
    Connected,
    Disconnected,
}

/// Latido que se manda a `POST /status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatusReport {
    pub status: TunnelStatus,
    /// Revisión de configuración que quedó aplicada (WireGuard + rutas). NetLoom 2.0 la usa
    /// para mostrar el equipo como sincronizado; sin esto queda "pendiente".
    pub applied_revision: Option<i64>,
    pub bytes_sent: Option<u64>,
    pub bytes_received: Option<u64>,
    /// Postura del equipo (cifrado, antivirus, firewall, nombre y número de serie).
    pub posture: Option<crate::posture::Posture>,
}

impl StatusReport {
    pub fn new(status: TunnelStatus) -> Self {
        Self { status, applied_revision: None, bytes_sent: None, bytes_received: None, posture: None }
    }
}

/// Datos públicos del servidor (`GET /settings`). Un servidor 2.0 no manda las versiones.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClientSettings {
    pub server_version: Option<String>,
    pub min_client_version: Option<String>,
    /// Puerto STUN del hub (UDP, y el siguiente). `None`: sin STUN o servidor anterior a 2.1.
    pub stun_port: Option<u16>,
    /// Puerto del relay TLS. `None`: sin relay (o sin TLS en el servidor).
    pub relay_port: Option<u16>,
    /// El relay acepta el `peer_id` en el saludo.
    pub relay_peer: bool,
}

impl ClientSettings {
    pub fn from_json(v: &Value) -> Self {
        let s = |k: &str| v.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
        let port = |k: &str| v.get(k).and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0);
        Self {
            server_version: s("server_version"),
            min_client_version: s("min_client_version"),
            stun_port: port("stun_port").filter(|p| *p < u16::MAX),
            relay_port: port("relay_port"),
            relay_peer: v.get("relay_peer").and_then(Value::as_bool).unwrap_or(false),
        }
    }
}

/// Cuerpo de `POST /mesh/candidates`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshCandidates {
    pub listen_port: u16,
    /// `ip:puerto`: las IPs de las placas de red y, si se conoce, la dirección pública (STUN).
    pub local_endpoints: Vec<String>,
    /// Este equipo aplica `inbound` con un firewall local.
    pub firewall: bool,
    pub nat_type: crate::stun::NatType,
}

impl MeshCandidates {
    pub fn body(&self, peer: Value) -> Value {
        json!({
            "peer_id": peer,
            "listen_port": self.listen_port,
            "local_endpoints": self.local_endpoints,
            "firewall": self.firewall,
            "nat_type": self.nat_type.as_str(),
        })
    }
}

/// Operaciones del servidor. Hay una implementación HTTP y otra falsa para tests.
#[async_trait]
pub trait ControlPlane: Send + Sync {
    async fn login(&self, username: &str, password: &Secret, auth: AuthMethod) -> Result<Session>;
    async fn fetch_config(&self, session: &Session) -> Result<Value>;
    async fn delta(&self, session: &Session, since_revision: i64) -> Result<Delta>;
    async fn report_status(&self, session: &Session, report: &StatusReport) -> Result<HeartbeatReply>;
    async fn disconnect(&self, session: &Session) -> Result<()>;

    /// `POST /refresh`: access token nuevo (y refresh token nuevo) sin contraseña.
    /// `SessionExpired` si el servidor lo rechaza (401): hay que volver a iniciar sesión.
    /// `Unsupported` en un servidor 2.0 (404/405): ahí sí se vuelve a hacer login.
    async fn refresh(&self, _refresh_token: &Secret) -> Result<Session> {
        Err(Error::new(ErrorKind::Unsupported, "El servidor no tiene /refresh."))
    }

    /// Versión del servidor y mínima de cliente. Sin autenticación.
    async fn client_settings(&self) -> Result<ClientSettings> {
        Ok(ClientSettings::default())
    }

    // ── Mesh (NetLoom 2.0). Un servidor 1.x responde 404: se toma como "sin mesh". ──
    async fn mesh_candidates(&self, _s: &Session, _candidates: &MeshCandidates) -> Result<()> {
        Err(Error::new(ErrorKind::Unsupported, "El servidor no tiene mesh."))
    }
    async fn mesh_plan(&self, _s: &Session) -> Result<MeshPlan> {
        Err(Error::new(ErrorKind::Unsupported, "El servidor no tiene mesh."))
    }
    async fn mesh_status(&self, _s: &Session, _direct: &[i64], _relayed: &[i64]) -> Result<()> {
        Err(Error::new(ErrorKind::Unsupported, "El servidor no tiene mesh."))
    }
}

/// Crea el cliente adecuado para un nodo.
pub trait ControlPlaneFactory: Send + Sync {
    fn for_profile(&self, profile: &Profile) -> Result<Arc<dyn ControlPlane>>;
}

pub struct HttpFactory;

impl ControlPlaneFactory for HttpFactory {
    fn for_profile(&self, profile: &Profile) -> Result<Arc<dyn ControlPlane>> {
        Ok(Arc::new(HttpControlPlane::new(profile)?))
    }
}

pub struct HttpControlPlane {
    base: String,
    http: reqwest::Client,
    /// HTTPS (con X25519MLKEM768): solo así se piden claves precompartidas.
    pq_tls: bool,
}

/// Cuerpo de `POST /status` (latido).
fn status_body(peer: Value, r: &StatusReport, pq_tls: bool) -> Value {
    let status = match r.status {
        TunnelStatus::Connected => "connected",
        TunnelStatus::Disconnected => "disconnected",
    };
    let mut body = json!({
        "peer_id": peer,
        "tunnel_status": status,
        "last_handshake": Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        // Aplica claves precompartidas (hub y mesh) y su TLS ofrece X25519MLKEM768; por HTTP
        // plano la clave viajaría en claro, así que no se pide.
        "capabilities": if pq_tls { CAPABILITIES } else { &[] },
    });
    if let Some(rev) = r.applied_revision.filter(|r| *r > 0) {
        body["applied_revision"] = rev.into();
    }
    if let Some(b) = r.bytes_sent {
        body["bytes_sent"] = b.into();
    }
    if let Some(b) = r.bytes_received {
        body["bytes_received"] = b.into();
    }
    if let Some(p) = &r.posture {
        body["posture"] = serde_json::to_value(p).unwrap_or(Value::Null);
    }
    body
}

/// Lo que esta app declara en el latido.
pub const CAPABILITIES: &[&str] = &["psk"];

/// TLS de toda la app: aws-lc-rs con el intercambio híbrido post-cuántico `X25519MLKEM768`
/// primero (las claves precompartidas de WireGuard viajan por este canal).
pub fn crypto_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// reqwest usa el proveedor por defecto del proceso (modos Verify e Insecure).
fn install_crypto_provider() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = crypto_provider().install_default();
    });
}

impl HttpControlPlane {
    pub fn new(profile: &Profile) -> Result<Self> {
        install_crypto_provider();
        let builder = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(10))
            .connect_timeout(std::time::Duration::from_secs(6))
            .user_agent(user_agent())
            .https_only(!profile.allow_plain_http);
        let builder = match &profile.tls {
            TlsMode::Verify => builder,
            TlsMode::Pinned { sha256 } => builder.use_preconfigured_tls(pinning::client_config(sha256)?),
            TlsMode::Insecure => builder.danger_accept_invalid_certs(true),
        };
        let http = builder
            .build()
            .map_err(|e| Error::new(ErrorKind::Profile, format!("No se pudo crear el cliente HTTP: {e}")))?;
        let base = profile.base_url.trim_end_matches('/').to_owned();
        let pq_tls = base.to_ascii_lowercase().starts_with("https://");
        Ok(Self { base, http, pq_tls })
    }

    fn url(&self, path: &str) -> String {
        format!("{}/api/v1/client/{path}", self.base)
    }

    async fn send(&self, req: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        let resp = req.send().await.map_err(classify_transport)?;
        let status = resp.status();
        if status.is_success() {
            return Ok(resp);
        }
        let body = resp.text().await.unwrap_or_default();
        let detail = server_detail(&body);
        Err(match status.as_u16() {
            401 if is_session_expired_detail(&detail) => Error::new(ErrorKind::SessionExpired, SESSION_EXPIRED_MESSAGE),
            401 | 403 => Error::new(ErrorKind::Auth, "Usuario o contraseña incorrectos."),
            // Endpoint inexistente: servidor 1.x sin la función (por ejemplo, mesh).
            404 | 405 => Error::new(ErrorKind::Unsupported, format!("El servidor no tiene esta función{detail}")),
            code => Error::new(ErrorKind::Server, format!("El servidor respondió {code}{detail}")),
        })
    }
}

fn os_name() -> &'static str {
    match std::env::consts::OS {
        "windows" => "windows",
        "macos" => "macos",
        _ => "linux",
    }
}

/// NetLoom 2.0 detecta el sistema operativo del equipo **solo** por el User-Agent
/// (busca "windows", "mac os"/"darwin", "linux"). Sin esto registra el peer como "unknown".
pub fn user_agent() -> String {
    let os = match std::env::consts::OS {
        "windows" => "Windows NT 10.0",
        "macos" => "Macintosh; Mac OS X",
        // Igual que los navegadores de Android: el servidor lo registra como Linux.
        "android" => "Linux; Android",
        _ => "X11; Linux",
    };
    format!("NETLoom/{} ({os})", env!("CARGO_PKG_VERSION"))
}

fn peer_id_value(s: &Session) -> Option<Value> {
    let id = s.peer_id.as_ref()?;
    Some(id.parse::<i64>().map(Value::from).unwrap_or_else(|_| Value::from(id.clone())))
}

fn server_detail(body: &str) -> String {
    serde_json::from_str::<Value>(body)
        .ok()
        .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_owned))
        .map(|d| format!(": {}", d.chars().take(200).collect::<String>()))
        .unwrap_or_default()
}

fn classify_transport(e: reqwest::Error) -> Error {
    let text = format!("{e:?}");
    if e.is_timeout() {
        return Error::new(ErrorKind::Network, "El servidor no respondió a tiempo.");
    }
    if text.contains("certificate") || text.contains("InvalidCertificate") || text.contains("CertNotPinned") {
        return Error::new(
            ErrorKind::Tls,
            "No se pudo validar el certificado del servidor. Si es autofirmado, fijá su huella SHA-256 en el nodo.",
        );
    }
    if e.is_connect() {
        return Error::new(ErrorKind::Network, "No se pudo conectar con el servidor.");
    }
    Error::new(ErrorKind::Network, format!("Error de red: {e}"))
}

fn session_from_login(v: &Value) -> Result<Session> {
    let token = v
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::new(ErrorKind::Server, "El login no devolvió access_token."))?;
    let expires_in = v.get("expires_in").and_then(Value::as_i64).unwrap_or(3600).clamp(60, 86_400);
    let peer_id = v
        .get("metadata")
        .and_then(|m| m.get("peer_id"))
        .or_else(|| v.get("device_id"))
        .and_then(|x| match x {
            Value::String(s) if !s.is_empty() => Some(s.clone()),
            Value::Number(n) => Some(n.to_string()),
            _ => None,
        });
    Ok(Session {
        access_token: Secret::new(token),
        expires_at: Utc::now() + Duration::seconds(expires_in),
        peer_id,
        session_expires_at: v.get("session_expires_at").and_then(parse_time),
        refresh_token: v.get("refresh_token").and_then(Value::as_str).filter(|t| !t.is_empty()).map(Secret::new),
    })
}

/// Respuesta de `POST /refresh` según el código y el cuerpo.
///
/// - 200: la sesión nueva (el refresh token viejo ya quedó revocado).
/// - 401/403: el servidor no renueva (token vencido o revocado, usuario inactivo o sesión del
///   equipo vencida): `SessionExpired`. **Nunca** se vuelve a entrar con la contraseña guardada.
/// - 404/405: servidor 2.0 sin `/refresh`: `Unsupported` (ahí sí, login con contraseña).
pub fn refresh_outcome(code: u16, body: &str) -> Result<Session> {
    match code {
        200 | 201 => {
            let v: Value = serde_json::from_str(body)
                .map_err(|e| Error::new(ErrorKind::Server, format!("Respuesta de /refresh inválida: {e}")))?;
            session_from_login(&v)
        }
        401 | 403 => Err(Error::new(ErrorKind::SessionExpired, SESSION_EXPIRED_MESSAGE)),
        404 | 405 => Err(Error::new(ErrorKind::Unsupported, "El servidor no tiene /refresh.")),
        code => Err(Error::new(ErrorKind::Server, format!("/refresh: el servidor respondió {code}{}", server_detail(body)))),
    }
}

#[async_trait]
impl ControlPlane for HttpControlPlane {
    async fn login(&self, username: &str, password: &Secret, auth: AuthMethod) -> Result<Session> {
        let body = json!({
            "username": username,
            "password": password.expose(),
            "os": os_name(),
            "auth_method": auth.as_str(),
        });
        let resp = self.http.post(self.url("login")).json(&body).send().await.map_err(classify_transport)?;
        match resp.status().as_u16() {
            // NetLoom 2.0 responde 409 si el equipo mandó un latido hace menos de 30 s
            // (otra sesión activa, o la nuestra recién cortada). El controlador reintenta.
            409 => {
                let v: Value = resp.json().await.unwrap_or(Value::Null);
                if v.get("access_token").is_some() {
                    return session_from_login(&v);
                }
                Err(Error::new(
                    ErrorKind::SessionActive,
                    "El servidor todavía ve una sesión activa de este usuario (en otro equipo o una conexión recién cortada).",
                ))
            }
            200 | 201 => {
                let v: Value = resp
                    .json()
                    .await
                    .map_err(|e| Error::new(ErrorKind::Server, format!("Respuesta de login inválida: {e}")))?;
                session_from_login(&v).map_err(|e| {
                    if v.get("access_token").is_none() {
                        Error::new(
                            ErrorKind::Server,
                            "El servidor indica que este dispositivo ya tiene una sesión activa (409).",
                        )
                    } else {
                        e
                    }
                })
            }
            401 | 403 => Err(Error::new(ErrorKind::Auth, "Usuario o contraseña incorrectos.")),
            code => {
                let detail = server_detail(&resp.text().await.unwrap_or_default());
                Err(Error::new(ErrorKind::Server, format!("Login: el servidor respondió {code}{detail}")))
            }
        }
    }

    async fn refresh(&self, refresh_token: &Secret) -> Result<Session> {
        let body = json!({"refresh_token": refresh_token.expose()});
        let resp = self.http.post(self.url("refresh")).json(&body).send().await.map_err(classify_transport)?;
        let code = resp.status().as_u16();
        let text = resp.text().await.unwrap_or_default();
        refresh_outcome(code, &text)
    }

    async fn fetch_config(&self, s: &Session) -> Result<Value> {
        let resp = self.send(self.http.get(self.url("config")).bearer_auth(s.access_token.expose())).await?;
        resp.json().await.map_err(|e| Error::new(ErrorKind::InvalidConfig, format!("JSON inválido: {e}")))
    }

    async fn delta(&self, s: &Session, since: i64) -> Result<Delta> {
        let req = self
            .http
            .get(self.url("config/delta"))
            .query(&[("client_revision", since)])
            .bearer_auth(s.access_token.expose());
        let v: Value = self
            .send(req)
            .await?
            .json()
            .await
            .map_err(|e| Error::new(ErrorKind::Server, format!("Delta inválido: {e}")))?;
        Ok(Delta {
            has_changes: v.get("has_changes").and_then(Value::as_bool).unwrap_or(false),
            current_revision: v.get("current_revision").and_then(Value::as_i64),
            session_expired: flag(&v, "session_expired"),
        })
    }

    async fn report_status(&self, s: &Session, r: &StatusReport) -> Result<HeartbeatReply> {
        let Some(peer) = peer_id_value(s) else { return Ok(HeartbeatReply::default()) };
        let body = status_body(peer, r, self.pq_tls);
        let resp = self.send(self.http.post(self.url("status")).json(&body).bearer_auth(s.access_token.expose())).await?;
        // Un cuerpo que no se entiende no hace fallar el latido (servidores viejos: `{"status": "ok"}`).
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        Ok(HeartbeatReply::from_json(&v))
    }

    async fn mesh_candidates(&self, s: &Session, c: &MeshCandidates) -> Result<()> {
        let Some(peer) = peer_id_value(s) else { return Ok(()) };
        // Un servidor 2.0 ignora `firewall` y `nat_type`.
        let body = c.body(peer);
        self.send(self.http.post(self.url("mesh/candidates")).json(&body).bearer_auth(s.access_token.expose()))
            .await
            .map(|_| ())
    }

    async fn mesh_plan(&self, s: &Session) -> Result<MeshPlan> {
        let Some(peer) = s.peer_id.clone() else {
            return Err(Error::new(ErrorKind::Server, "El login no devolvió el id del equipo."));
        };
        let req = self.http.get(self.url("mesh")).query(&[("peer_id", peer)]).bearer_auth(s.access_token.expose());
        let v: Value = self
            .send(req)
            .await?
            .json()
            .await
            .map_err(|e| Error::new(ErrorKind::Server, format!("Respuesta de mesh inválida: {e}")))?;
        MeshPlan::from_json(&v)
    }

    async fn mesh_status(&self, s: &Session, direct: &[i64], relayed: &[i64]) -> Result<()> {
        let Some(peer) = peer_id_value(s) else { return Ok(()) };
        let body = json!({"peer_id": peer, "direct": direct, "relayed": relayed});
        self.send(self.http.post(self.url("mesh/status")).json(&body).bearer_auth(s.access_token.expose()))
            .await
            .map(|_| ())
    }

    async fn disconnect(&self, s: &Session) -> Result<()> {
        self.send(self.http.post(self.url("disconnect")).bearer_auth(s.access_token.expose()))
            .await
            .map(|_| ())
    }

    async fn client_settings(&self) -> Result<ClientSettings> {
        let v: Value = self
            .send(self.http.get(self.url("settings")))
            .await?
            .json()
            .await
            .map_err(|e| Error::new(ErrorKind::Server, format!("Respuesta de settings inválida: {e}")))?;
        Ok(ClientSettings::from_json(&v))
    }
}

/// TLS para conexiones propias (relay en TCP 7773) con las mismas reglas que la API: huella
/// fijada, certificados del sistema o, si el nodo lo pide explícitamente, sin verificar.
pub fn tls_config(mode: &TlsMode) -> Result<rustls::ClientConfig> {
    match mode {
        TlsMode::Pinned { sha256 } => pinning::client_config(sha256),
        TlsMode::Verify => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls_native_certs::load_native_certs().certs {
                let _ = roots.add(cert);
            }
            rustls::ClientConfig::builder_with_provider(Arc::new(crypto_provider()))
                .with_safe_default_protocol_versions()
                .map_err(|e| Error::new(ErrorKind::Tls, e.to_string()))
                .map(|b| b.with_root_certificates(roots).with_no_client_auth())
        }
        TlsMode::Insecure => pinning::insecure_config(),
    }
}

/// Verificador TLS que acepta únicamente el certificado cuya huella SHA-256 coincide.
mod pinning {
    use super::*;
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use sha2::{Digest, Sha256};

    #[derive(Debug)]
    struct PinnedVerifier {
        sha256: Vec<u8>,
        provider: Arc<CryptoProvider>,
    }

    impl ServerCertVerifier for PinnedVerifier {
        fn verify_server_cert(
            &self,
            end_entity: &CertificateDer<'_>,
            _intermediates: &[CertificateDer<'_>],
            _server_name: &ServerName<'_>,
            _ocsp: &[u8],
            _now: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            if self.sha256.is_empty() || Sha256::digest(end_entity.as_ref()).as_slice() == self.sha256.as_slice() {
                Ok(ServerCertVerified::assertion())
            } else {
                Err(rustls::Error::General("CertNotPinned: la huella del certificado no coincide".into()))
            }
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &CertificateDer<'_>,
            dss: &DigitallySignedStruct,
        ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
        }

        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }

    /// Modo «sin verificar» del nodo (pedido explícito, solo laboratorio): `sha256` vacío
    /// significa aceptar cualquier certificado, como `danger_accept_invalid_certs` de la API.
    pub fn insecure_config() -> Result<rustls::ClientConfig> {
        build(Vec::new())
    }

    pub fn client_config(sha256_hex: &str) -> Result<rustls::ClientConfig> {
        let sha256 = hex::decode(sha256_hex)
            .ok()
            .filter(|b| b.len() == 32)
            .ok_or_else(|| Error::new(ErrorKind::Profile, "Huella SHA-256 inválida."))?;
        build(sha256)
    }

    fn build(sha256: Vec<u8>) -> Result<rustls::ClientConfig> {
        let provider = Arc::new(crypto_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .map_err(|e| Error::new(ErrorKind::Tls, e.to_string()))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedVerifier { sha256, provider }))
            .with_no_client_auth();
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_login_response() {
        let s = session_from_login(&json!({"access_token": "t", "expires_in": 3600, "device_id": 5})).unwrap();
        assert_eq!(s.peer_id.as_deref(), Some("5"));
        assert!(s.is_fresh(Utc::now()));
        assert!(!s.is_fresh(Utc::now() + Duration::seconds(3600)));
    }

    #[test]
    fn login_carries_the_device_session_expiry() {
        let s = session_from_login(&json!({"access_token": "t", "device_id": 5, "session_expires_at": "2027-01-10T12:00:00+00:00"})).unwrap();
        assert_eq!(s.session_expires_at.unwrap().to_rfc3339(), "2027-01-10T12:00:00+00:00");
        // Sin zona: UTC. `null` o ausente (servidor viejo, o el equipo no vence): sin dato.
        let s = session_from_login(&json!({"access_token": "t", "session_expires_at": "2027-01-10T12:00:00.5"})).unwrap();
        assert_eq!(s.session_expires_at.unwrap().timestamp(), 1_799_582_400);
        assert_eq!(session_from_login(&json!({"access_token": "t", "session_expires_at": null})).unwrap().session_expires_at, None);
        assert_eq!(session_from_login(&json!({"access_token": "t"})).unwrap().session_expires_at, None);
        assert_eq!(session_from_login(&json!({"access_token": "t", "session_expires_at": "mañana"})).unwrap().session_expires_at, None);
    }

    #[test]
    fn sessions_stored_by_older_versions_still_load() {
        let old = r#"{"access_token":"t","expires_at":"2026-12-16T10:00:00Z","peer_id":"5"}"#;
        let s: Session = serde_json::from_str(old).unwrap();
        assert_eq!(s.session_expires_at, None);
        assert!(s.refresh_token.is_none());
    }

    #[test]
    fn login_keeps_the_refresh_token() {
        let s = session_from_login(&json!({"access_token": "t", "refresh_token": "r1", "expires_in": 3600, "device_id": 5})).unwrap();
        assert_eq!(s.refresh_token.as_ref().map(|t| t.expose()), Some("r1"));
        // Guardada y vuelta a leer, igual.
        let back: Session = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back.refresh_token.as_ref().map(|t| t.expose()), Some("r1"));
        assert!(session_from_login(&json!({"access_token": "t", "refresh_token": ""})).unwrap().refresh_token.is_none());
    }

    #[test]
    fn config_flags_from_new_and_old_servers() {
        let new = json!({"revision": 3, "session_expired": true, "session_expires_at": "2027-01-10T12:00:00Z",
            "posture": {"status": "ok", "processes": ["C:\\EDR\\agent.exe", "", 5, "falcon", "falcon"]}});
        let f = ConfigFlags::from_json(&new);
        assert!(f.session_expired);
        assert!(f.session_expires_at.is_some());
        assert_eq!(f.processes, Some(vec!["C:\\EDR\\agent.exe".to_string(), "falcon".to_string()]));
        // Servidor viejo: no vence, no pide procesos (None, distinto de una lista vacía).
        assert_eq!(ConfigFlags::from_json(&json!({"revision": 3})), ConfigFlags::default());
        assert_eq!(ConfigFlags::from_json(&json!({"posture": {"status": null}})).processes, None);
        assert_eq!(ConfigFlags::from_json(&json!({"posture": {"processes": []}})).processes, Some(vec![]));
        assert!(!ConfigFlags::from_json(&json!({"session_expired": "yes"})).session_expired);
    }

    #[test]
    fn settings_with_stun_and_relay() {
        let st = ClientSettings::from_json(&json!({"client_retry_enabled": true, "stun_port": 3478, "relay_port": 7773,
            "relay_peer": true, "server_version": "2.1.0"}));
        assert_eq!((st.stun_port, st.relay_port, st.relay_peer), (Some(3478), Some(7773), true));
        // STUN o relay apagados (null), o un servidor 2.0 que no los manda: sin nada.
        let off = ClientSettings::from_json(&json!({"stun_port": null, "relay_port": null, "relay_peer": false}));
        assert_eq!((off.stun_port, off.relay_port, off.relay_peer), (None, None, false));
        assert_eq!(ClientSettings::from_json(&json!({"client_retry_enabled": true})), ClientSettings::default());
        // Valores imposibles se descartan (el segundo puerto STUN es +1).
        let bad = ClientSettings::from_json(&json!({"stun_port": 65535, "relay_port": 70000}));
        assert_eq!((bad.stun_port, bad.relay_port), (None, None));
    }

    #[test]
    fn candidates_carry_firewall_and_nat_type() {
        let c = MeshCandidates {
            listen_port: 51821,
            local_endpoints: vec!["192.168.1.20:51821".into()],
            firewall: true,
            nat_type: crate::stun::NatType::Cone,
        };
        assert_eq!(
            c.body(json!(12)),
            json!({"peer_id": 12, "listen_port": 51821, "local_endpoints": ["192.168.1.20:51821"], "firewall": true, "nat_type": "cone"})
        );
    }

    #[test]
    fn relay_tls_follows_the_node_tls_mode() {
        let cfg = tls_config(&TlsMode::Pinned { sha256: "ab".repeat(32) }).unwrap();
        assert_eq!(cfg.crypto_provider().kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
        assert!(tls_config(&TlsMode::Pinned { sha256: "corta".into() }).is_err());
        assert!(tls_config(&TlsMode::Verify).is_ok());
        assert!(tls_config(&TlsMode::Insecure).is_ok());
    }

    #[test]
    fn heartbeat_reply_from_new_and_old_servers() {
        let r = HeartbeatReply::from_json(&json!({"status": "ok", "session_expired": true, "posture": {"processes": ["agent"]}}));
        assert_eq!(r, HeartbeatReply { session_expired: true, processes: Some(vec!["agent".into()]) });
        assert_eq!(HeartbeatReply::from_json(&json!({"status": "ok", "timestamp": "…"})), HeartbeatReply::default());
        assert_eq!(HeartbeatReply::from_json(&Value::Null), HeartbeatReply::default());
    }

    #[test]
    fn processes_list_is_capped_at_64() {
        let many: Vec<Value> = (0..100).map(|i| json!(format!("p{i}"))).collect();
        let f = ConfigFlags::from_json(&json!({"posture": {"processes": many}}));
        assert_eq!(f.processes.unwrap().len(), crate::posture::MAX_PROCESSES);
    }

    #[test]
    fn refresh_401_means_sign_in_again_never_the_password() {
        // Los dos 401 que manda el servidor en /refresh: sesión del equipo vencida y token
        // inválido/vencido/revocado. Ninguno es «contraseña incorrecta» (Auth), que haría que
        // el controlador vuelva a entrar con la contraseña guardada.
        for body in [r#"{"detail": "Device session expired: sign in again"}"#, r#"{"detail": "Invalid or expired refresh token"}"#, ""] {
            let e = refresh_outcome(401, body).unwrap_err();
            assert_eq!(e.kind, ErrorKind::SessionExpired, "{body}");
            assert_eq!(e.message, SESSION_EXPIRED_MESSAGE);
        }
        assert_eq!(refresh_outcome(403, "").unwrap_err().kind, ErrorKind::SessionExpired);
        // Servidor 2.0 sin /refresh: se puede volver al login con contraseña.
        assert_eq!(refresh_outcome(404, "").unwrap_err().kind, ErrorKind::Unsupported);
        assert_eq!(refresh_outcome(405, "").unwrap_err().kind, ErrorKind::Unsupported);
        assert_eq!(refresh_outcome(502, "").unwrap_err().kind, ErrorKind::Server);
        // 200: sesión nueva con el refresh token rotado; device_id puede venir null.
        let s = refresh_outcome(200, r#"{"access_token": "a2", "refresh_token": "r2", "expires_in": 3600, "device_id": null}"#).unwrap();
        assert_eq!((s.access_token.expose(), s.refresh_token.as_ref().map(|t| t.expose())), ("a2", Some("r2")));
        assert_eq!(s.peer_id, None);
        // Los 401 de las demás rutas siguen igual: el de sesión vencida se reconoce por el detalle.
        assert!(is_session_expired_detail(": Device session expired: sign in again"));
        assert!(!is_session_expired_detail(": Invalid credentials"));
    }

    #[test]
    fn user_agent_lets_the_server_detect_the_os() {
        let ua = user_agent().to_lowercase();
        // Las mismas pruebas que hace NetLoom 2.0 (routers/client.py::_detect_os).
        let detected = if ua.contains("windows") {
            "windows"
        } else if ua.contains("darwin") || ua.contains("mac os") || ua.contains("macos") {
            "macos"
        } else if ua.contains("linux") {
            "linux"
        } else {
            "unknown"
        };
        assert_eq!(detected, os_name());
    }

    #[test]
    fn http_client_refuses_plain_http_by_default() {
        let p = Profile::new("x", "https://vpn.example.com", "u").validated().unwrap();
        assert!(HttpControlPlane::new(&p).is_ok());
        let pinned = Profile { tls: TlsMode::Pinned { sha256: "ab".repeat(32) }, ..p };
        assert!(HttpControlPlane::new(&pinned).is_ok());
        let insecure = Profile { tls: TlsMode::Insecure, ..pinned };
        assert!(HttpControlPlane::new(&insecure).is_ok());
    }

    #[test]
    fn tls_offers_the_post_quantum_exchange_first() {
        let p = crypto_provider();
        assert_eq!(p.kx_groups[0].name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[test]
    fn heartbeat_declares_preshared_key_support() {
        let r = StatusReport { status: TunnelStatus::Connected, applied_revision: Some(3), bytes_sent: None, bytes_received: None, posture: None };
        let body = status_body(json!(5), &r, true);
        assert_eq!(body["capabilities"], json!(["psk"]));
        assert_eq!(body["applied_revision"], json!(3));
    }

    #[test]
    fn heartbeat_carries_the_posture_when_known() {
        let p = crate::posture::linux_from("6.8.0", "ana-nb", Some("PF1"));
        let r = StatusReport { status: TunnelStatus::Connected, applied_revision: None, bytes_sent: None, bytes_received: None, posture: Some(p) };
        let body = status_body(json!(5), &r, true);
        assert_eq!(body["posture"]["hostname"], json!("ana-nb"));
        assert_eq!(body["posture"]["serial_number"], json!("PF1"));
        assert_eq!(body["posture"]["disk_encrypted"], Value::Null);
        let r = StatusReport { posture: None, ..r };
        assert!(status_body(json!(5), &r, true).get("posture").is_none());
    }

    #[test]
    fn plain_http_does_not_declare_preshared_keys() {
        // Sin TLS (post-cuántico) la clave viajaría en claro: no se pide.
        let r = StatusReport { status: TunnelStatus::Connected, applied_revision: None, bytes_sent: None, bytes_received: None, posture: None };
        assert_eq!(status_body(json!(5), &r, false)["capabilities"], json!([]));
        let mut p = Profile::new("x", "http://vpn.example.com", "u");
        p.allow_plain_http = true;
        assert!(!HttpControlPlane::new(&p.validated().unwrap()).unwrap().pq_tls);
        let p = Profile::new("x", "https://vpn.example.com", "u").validated().unwrap();
        assert!(HttpControlPlane::new(&p).unwrap().pq_tls);
    }
}

/// Obtiene la huella SHA-256 del certificado que presenta el servidor, para que el
/// usuario la compare con la que le dio su administrador y la fije en el nodo.
pub async fn probe_fingerprint(base_url: &str) -> Result<String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use sha2::{Digest, Sha256};
    use std::sync::Mutex;

    #[derive(Debug)]
    struct Capture {
        seen: Mutex<Option<String>>,
        provider: Arc<CryptoProvider>,
    }
    impl ServerCertVerifier for Capture {
        fn verify_server_cert(
            &self,
            ee: &CertificateDer<'_>,
            _: &[CertificateDer<'_>],
            _: &ServerName<'_>,
            _: &[u8],
            _: UnixTime,
        ) -> std::result::Result<ServerCertVerified, rustls::Error> {
            *self.seen.lock().unwrap() = Some(hex::encode(Sha256::digest(ee.as_ref())));
            // Se corta la conexión acá: no se envía nada al servidor.
            Err(rustls::Error::General("probe".into()))
        }
        fn verify_tls12_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(m, c, d, &self.provider.signature_verification_algorithms)
        }
        fn verify_tls13_signature(&self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(m, c, d, &self.provider.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.provider.signature_verification_algorithms.supported_schemes()
        }
    }

    let url = if base_url.contains("://") { base_url.to_owned() } else { format!("https://{base_url}") };
    if !url.starts_with("https://") {
        return Err(Error::new(ErrorKind::Profile, "La huella solo aplica a URLs https://"));
    }
    let provider = Arc::new(crypto_provider());
    let capture = Arc::new(Capture { seen: Mutex::new(None), provider: provider.clone() });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| Error::new(ErrorKind::Tls, e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(capture.clone())
        .with_no_client_auth();
    let http = reqwest::Client::builder()
        .use_preconfigured_tls(cfg)
        .timeout(std::time::Duration::from_secs(8))
        .build()
        .map_err(|e| Error::new(ErrorKind::Network, e.to_string()))?;
    let _ = http.get(&url).send().await;
    let fp = capture.seen.lock().unwrap().clone();
    fp.map(|hex| {
        hex.as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap().to_uppercase())
            .collect::<Vec<_>>()
            .join(":")
    })
    .ok_or_else(|| Error::new(ErrorKind::Network, "No se pudo conectar con el servidor para leer su certificado."))
}

/// Servidor de demostración: permite probar la UI completa sin servidor ni privilegios
/// (`NETLOOM_DEMO=1`). Cualquier usuario con contraseña "demo" funciona.
pub mod demo {
    use super::*;

    pub struct DemoFactory;

    impl ControlPlaneFactory for DemoFactory {
        fn for_profile(&self, _profile: &Profile) -> Result<Arc<dyn ControlPlane>> {
            Ok(Arc::new(DemoServer))
        }
    }

    pub struct DemoServer;

    /// Par del demo que "responde" el enlace directo (el otro queda por el hub).
    pub const DEMO_MESH_DIRECT: &str = "hJ4c8k1oQ0Q6cO2YbU6m2pM9dF4rS0aX3wZ7eT1yV5g=";

    #[async_trait]
    impl ControlPlane for DemoServer {
        async fn login(&self, _u: &str, password: &Secret, _a: AuthMethod) -> Result<Session> {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            if password.expose() != "demo" {
                return Err(Error::new(ErrorKind::Auth, "Usuario o contraseña incorrectos. (En modo demo la contraseña es 'demo'.)"));
            }
            Ok(Session {
                access_token: Secret::new("demo"),
                expires_at: Utc::now() + Duration::hours(1),
                peer_id: Some("1".into()),
                session_expires_at: None,
                refresh_token: None,
            })
        }
        async fn fetch_config(&self, _s: &Session) -> Result<Value> {
            tokio::time::sleep(std::time::Duration::from_millis(500)).await;
            Ok(json!({
                "peer": {"private_key": "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "address": "100.79.0.6/32", "dns": "100.79.0.1, empresa.local"},
                "server": {"public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "endpoint": "vpn.netloom.io", "port": 51820},
                "interface": {"allowed_ips": ["100.79.0.0/16", "192.168.70.0/24", "172.17.0.0/24"]},
                "metadata": {"peer_id": 1},
                "revision": 1
            }))
        }
        async fn delta(&self, _s: &Session, _since: i64) -> Result<Delta> {
            Ok(Delta::default())
        }
        async fn report_status(&self, _s: &Session, _r: &StatusReport) -> Result<HeartbeatReply> {
            Ok(HeartbeatReply::default())
        }
        async fn mesh_candidates(&self, _s: &Session, _c: &MeshCandidates) -> Result<()> {
            Ok(())
        }
        async fn mesh_plan(&self, _s: &Session) -> Result<MeshPlan> {
            MeshPlan::from_json(&json!({"enabled": true, "peers": [
                {"peer_id": 11, "name": "ana@empresa.local", "public_key": DEMO_MESH_DIRECT, "tunnel_ip": "100.79.0.11",
                 "endpoints": ["190.2.10.4:51821", "192.168.70.21:51821"], "persistent_keepalive": 5},
                {"peer_id": 12, "name": "deposito@empresa.local", "public_key": "Vq2bS6m0sAMRPq1o3PiI0dUHqZlOYn2cDy9bG6Lh0ks=",
                 "tunnel_ip": "100.79.0.12", "endpoints": ["181.30.5.9:40112"], "persistent_keepalive": 5}
            ]}))
        }
        async fn mesh_status(&self, _s: &Session, _d: &[i64], _r: &[i64]) -> Result<()> {
            Ok(())
        }
        async fn disconnect(&self, _s: &Session) -> Result<()> {
            Ok(())
        }
    }
}
