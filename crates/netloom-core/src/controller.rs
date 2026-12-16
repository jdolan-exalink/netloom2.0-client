//! Máquina de estados de la conexión.
//!
//! Un único *actor* (una tarea tokio) es dueño del túnel, la sesión y el estado.
//! La UI solo envía comandos y observa el estado por un canal `watch`. Así no hay
//! estado compartido entre hilos ni widgets tocados desde hilos secundarios, que
//! eran la fuente de cuelgues intermitentes del cliente anterior.
//!
//! ```text
//!  Disconnected ──Connect──▶ Connecting(auth → config → túnel → handshake) ──▶ Connected
//!       ▲                         │ error/timeout                                 │ handshake vencido
//!       │                         ▼                                               ▼
//!       └──Disconnect────────── Failed ◀── error de credenciales ─────────── Reconnecting (backoff)
//! ```
//!
//! **Sesión vencida** (`session_expired` en `GET /config`, en el delta o en la respuesta del
//! latido, o un 401 «Device session expired»): se baja el túnel, se borran la sesión **y la
//! contraseña guardada** del nodo y queda `Failed { kind: SessionExpired }`. No se vuelve a
//! entrar solo con la contraseña guardada: el servidor pide que la persona inicie sesión de
//! nuevo, así que la app espera a que la escriba (y no entra en un bucle de logins).

use crate::api::{ClientSettings, ConfigFlags, ControlPlane, ControlPlaneFactory, HeartbeatReply, MeshCandidates, Session, StatusReport, TunnelStatus, SESSION_EXPIRED_MESSAGE};
use crate::error::{Error, ErrorKind, Result};
use crate::firewall::InboundRule;
use crate::mesh::{local_candidates, with_srflx, Mesh, MeshAction, MeshLinkView};
use crate::nat::{api_host, NatTraversal, RelayHandle, RelayRequest};
use crate::relay::{HubPath, PathAction, PathMode, PathTiming};
use crate::stun::NatType;
use crate::profile::Profile;
use crate::routing::plan_routes;
use crate::secret::Secret;
use crate::secrets::{SecretKind, SecretStore};
use crate::store::Store;
use crate::tunnel::{TunnelBackend, TunnelStats};
use crate::wgconf::{ServerConfig, TunnelConfig};
use serde::Serialize;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{interval, sleep, Instant, MissedTickBehavior};
use tracing::{info, warn};
use uuid::Uuid;

const MESH_UNSUPPORTED_NOTE: &str = "El servidor no tiene mesh (NetLoom 1.x): todo el tráfico va por el hub.";
const MESH_LOCAL_UNSUPPORTED_NOTE: &str = "Este dispositivo todavía no soporta mesh: todo el tráfico va por el hub.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectStep {
    Authenticating,
    FetchingConfig,
    StartingTunnel,
    WaitingHandshake,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ConnectedInfo {
    pub profile_id: Uuid,
    pub profile_name: String,
    pub tunnel_ip: Option<IpAddr>,
    pub endpoint: String,
    pub since_unix: u64,
    pub stats: Option<TunnelStats>,
    /// Velocidad de bajada en bytes/s, medida entre las dos últimas lecturas.
    pub rx_rate: u64,
    /// Velocidad de subida en bytes/s.
    pub tx_rate: u64,
    pub routes: Vec<String>,
    pub full_tunnel: bool,
    /// MTU aplicado al túnel.
    pub mtu: u16,
    pub notes: Vec<String>,
    /// Servidores DNS y dominios de búsqueda aplicados al túnel.
    pub dns: Vec<String>,
    /// Revisión de configuración del servidor que está aplicada.
    pub revision: i64,
    pub mesh: MeshInfo,
    /// Versión que informa el servidor (2.1 o más nuevo).
    pub server_version: Option<String>,
    /// Versión mínima que pide el servidor, solo si este cliente es más viejo.
    pub update_required: Option<String>,
    /// Cuándo vence la sesión de este equipo en el servidor (`None`: no vence o el servidor no
    /// lo informa). La interfaz avisa cuando falta menos de un día.
    pub session_expires_at: Option<chrono::DateTime<chrono::Utc>>,
    /// El túnel con el hub va por el relay TLS (la red bloquea UDP): «Conectado por relay».
    pub via_relay: bool,
}

/// Estado del mesh para la UI.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct MeshInfo {
    /// `None`: todavía no se consultó. `Some(false)`: el servidor no tiene mesh o lo tiene apagado.
    pub server_enabled: Option<bool>,
    /// El usuario lo desactivó en el nodo.
    pub disabled_locally: bool,
    pub listen_port: Option<u16>,
    pub links: Vec<MeshLinkView>,
    /// Tipo de NAT de este equipo según STUN (`None`: el servidor no tiene STUN o no se midió).
    pub nat_type: Option<NatType>,
    /// Las reglas `inbound` se aplican con el firewall local.
    pub firewall: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnState {
    Disconnected,
    Connecting { profile_id: Uuid, step: ConnectStep, attempt: Option<u32> },
    Connected(Box<ConnectedInfo>),
    Reconnecting { profile_id: Uuid, attempt: u32, retry_in_secs: u64, reason: String },
    Disconnecting,
    Failed { kind: ErrorKind, message: String, client_public_key: Option<String> },
}

/// Anota la versión del servidor y, si este cliente quedó viejo, la mínima que pide.
fn apply_versions(info: &mut ConnectedInfo, st: &crate::api::ClientSettings) {
    info.server_version = st.server_version.clone();
    info.update_required = st
        .min_client_version
        .clone()
        .filter(|min| crate::version::is_older(crate::version::CLIENT_VERSION, min));
    if let Some(min) = &info.update_required {
        let note = format!(
            "El servidor pide NetLoom {min} o más nuevo (este es {}). Actualizá el cliente.",
            crate::version::CLIENT_VERSION
        );
        warn!("[version] {note}");
        info.notes.push(note);
    }
}

impl ConnState {
    pub fn is_busy(&self) -> bool {
        matches!(self, ConnState::Connecting { .. } | ConnState::Reconnecting { .. } | ConnState::Disconnecting)
    }
}

#[derive(Debug)]
enum Command {
    Connect,
    Disconnect,
    Shutdown(oneshot::Sender<()>),
}

#[derive(Debug, Clone)]
pub struct Timing {
    pub handshake_timeout: Duration,
    pub stats_every: Duration,
    pub sync_every: Duration,
    /// WireGuard renueva claves cada 2 min; sin handshake en 3 min, el enlace está caído.
    pub stale_handshake: Duration,
    pub backoff_max: Duration,
    /// Latido al servidor (`/status`) y vuelta del mesh. NetLoom 2.0 considera activa una
    /// sesión con latido de hace menos de 30 s y vence candidatos de mesh a los 5 min.
    pub heartbeat_every: Duration,
    /// Espera antes de reintentar un login rechazado con 409 (sesión activa).
    pub session_busy_wait: Duration,
    /// Sin handshake por UDP en este tiempo, se prueba el relay TLS (si el servidor lo tiene).
    pub relay_after: Duration,
    /// Con el relay en uso, cada cuánto se vuelve a probar UDP (se duplica con cada fallo, hasta 1 h).
    pub relay_probe_every: Duration,
    /// Cada cuánto se repite STUN (también cuando cambian las IPs del equipo).
    pub nat_every: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(30),
            stats_every: Duration::from_secs(1),
            sync_every: Duration::from_secs(60),
            stale_handshake: Duration::from_secs(180),
            backoff_max: Duration::from_secs(60),
            heartbeat_every: Duration::from_secs(10),
            session_busy_wait: Duration::from_secs(15),
            relay_after: Duration::from_secs(10),
            relay_probe_every: Duration::from_secs(300),
            nat_every: Duration::from_secs(300),
        }
    }
}

pub type LocalIps = Arc<dyn Fn() -> Vec<IpAddr> + Send + Sync>;

#[derive(Clone)]
pub struct Deps {
    pub store: Arc<Mutex<Store>>,
    pub secrets: Arc<dyn SecretStore>,
    pub api: Arc<dyn ControlPlaneFactory>,
    pub backend: Arc<dyn TunnelBackend>,
    pub local_ips: LocalIps,
    pub timing: Timing,
    /// Última postura leída del equipo ([`crate::posture::spawn_collector`]); va en cada latido.
    pub posture: watch::Receiver<Option<crate::posture::Posture>>,
    /// Interfaces y procesos del equipo, leídos en cada latido (`local_networks`, `processes`).
    pub probe: crate::posture::Probe,
    /// STUN y relay TLS ([`crate::nat::SystemNat`]; [`crate::nat::NoNat`] para no usarlos).
    pub nat: Arc<dyn NatTraversal>,
}

/// Lo que la UI usa para hablar con el actor.
#[derive(Clone)]
pub struct ControllerHandle {
    tx: mpsc::Sender<Command>,
    state: watch::Receiver<ConnState>,
}

impl ControllerHandle {
    pub fn connect(&self) {
        let _ = self.tx.try_send(Command::Connect);
    }
    pub fn disconnect(&self) {
        let _ = self.tx.try_send(Command::Disconnect);
    }
    /// Baja el túnel y termina el actor. Espera como máximo `timeout`.
    pub async fn shutdown(&self, timeout: Duration) {
        let (ack, done) = oneshot::channel();
        if self.tx.send(Command::Shutdown(ack)).await.is_ok() {
            let _ = tokio::time::timeout(timeout, done).await;
        }
    }
    pub fn current(&self) -> ConnState {
        self.state.borrow().clone()
    }
    pub fn subscribe(&self) -> watch::Receiver<ConnState> {
        self.state.clone()
    }
}

/// Bytes/s entre dos lecturas. Si los contadores bajan (el túnel se recreó), da 0.
fn rates(elapsed: Duration, rx0: u64, tx0: u64, now: &TunnelStats) -> (u64, u64) {
    let secs = elapsed.as_secs_f64();
    if secs < 0.05 {
        return (0, 0);
    }
    let per = |a: u64, b: u64| (b.saturating_sub(a) as f64 / secs).round() as u64;
    (per(rx0, now.rx_bytes), per(tx0, now.tx_bytes))
}

/// Lanza el actor en el runtime actual.
pub fn spawn(deps: Deps) -> ControllerHandle {
    let (tx, rx) = mpsc::channel(16);
    let (state_tx, state_rx) = watch::channel(ConnState::Disconnected);
    let actor = Actor { deps, rx, state: state_tx, session: None, active: None, pending_shutdown: None, last_error: None, epoch: Instant::now() };
    tokio::spawn(actor.run());
    ControllerHandle { tx, state: state_rx }
}

struct Active {
    profile: Profile,
    api: Arc<dyn ControlPlane>,
    conf_text: String,
    info: ConnectedInfo,
    /// Última lectura de contadores, para calcular la velocidad.
    last_sample: Option<(Instant, u64, u64)>,
    /// Hasta cuándo se tolera un túnel sin handshake (recién re-aplicado).
    grace_until: Instant,
    mesh: Mesh,
    /// Redes de la VPN (para no reportar como candidato una IP que cae adentro).
    vpn_nets: Vec<ipnet::IpNet>,
    /// Direcciones del túnel: no son redes locales del equipo.
    tunnel_ips: Vec<IpAddr>,
    /// Procesos que pide el servidor (`posture.processes`), el último pedido recibido.
    wanted_processes: Option<Vec<String>>,
    /// Config del túnel con el endpoint real del hub (la del relay se arma a partir de esta).
    base_cfg: TunnelConfig,
    /// STUN y relay que ofrece el servidor (`GET /settings`).
    settings: ClientSettings,
    /// Camino al hub: UDP o relay.
    path: HubPath,
    relay: Option<RelayHandle>,
    /// Access token vigente para el saludo del relay.
    token: watch::Sender<Secret>,
    nat: NatState,
    /// `None`: todavía no se probó el firewall local; `Some(false)`: no se puede (no se dice que filtra).
    firewall: Option<bool>,
    /// Reglas `inbound` aplicadas (se reaplican solo si cambian).
    inbound_applied: Option<Vec<InboundRule>>,
    /// Cuándo se aplicaron por última vez (para reaplicarlas si el backend no puede decir si siguen).
    inbound_at: Option<Instant>,
}

/// Lo último que dio STUN.
#[derive(Debug, Clone, Default)]
struct NatState {
    nat_type: Option<NatType>,
    /// Dirección pública del puerto de WireGuard (medida antes de levantar el túnel).
    srflx: Option<std::net::SocketAddr>,
    checked_at: Option<Instant>,
    /// IPs del equipo cuando se midió: si cambian, la red cambió y se mide de nuevo.
    ips: Vec<IpAddr>,
}

/// Config del túnel con el hub detrás del relay: el endpoint es el proxy local, el
/// `ListenPort` el único que acepta el proxy, y las IPs del relay (exactamente las que usa el
/// proxy) salen de los AllowedIPs: si no, con túnel completo, la conexión TLS entraría al mismo
/// túnel que transporta. Con túnel completo en Linux/macOS, entonces, el tráfico hacia la IP
/// del hub sale por fuera del túnel mientras se usa el relay (es TLS hacia el propio hub).
pub fn relay_config(base: &TunnelConfig, local: std::net::SocketAddr, wg_port: u16, remote_ips: &[IpAddr]) -> TunnelConfig {
    let mut c = base.clone();
    c.endpoint = crate::wgconf::Endpoint { host: local.ip().to_string(), port: local.port() };
    c.listen_port = Some(wg_port);
    for ip in remote_ips {
        let rest = crate::routing::subtract(&c.allowed_ips, &ipnet::IpNet::from(*ip));
        if !rest.is_empty() {
            c.allowed_ips = rest;
        }
    }
    c
}

/// Por qué no se usa el relay en este equipo (`None`: se puede).
///
/// En Windows con todo el tráfico por la VPN, WireGuard prende su *kill switch* solo si los
/// AllowedIPs son exactamente `0.0.0.0/0` o `::/0`. Sacar la IP del relay lo apaga (el tráfico
/// podría salir por fuera si el túnel cae) y no sacarla deja la conexión TLS adentro del túnel
/// que transporta (no anda). Ninguna de las dos es aceptable: ahí no hay relay.
pub fn relay_unavailable(windows: bool, cfg: &TunnelConfig) -> Option<&'static str> {
    let full = cfg.allowed_ips.iter().any(|n| n.prefix_len() == 0);
    (windows && full).then_some(RELAY_WINDOWS_FULL_TUNNEL)
}

pub const RELAY_WINDOWS_FULL_TUNNEL: &str = "UDP bloqueado: el relay no está disponible con todo el tráfico por la VPN en Windows.";

/// Un puerto UDP libre para el `ListenPort` del túnel cuando va por el relay y el perfil no
/// fija uno (el proxy necesita saber de qué puerto le habla WireGuard).
fn free_udp_port() -> Option<u16> {
    std::net::UdpSocket::bind(("0.0.0.0", 0)).ok()?.local_addr().ok().map(|a| a.port())
}

/// El túnel tiene handshake por UDP: aunque STUN no contestó (su puerto puede estar filtrado),
/// UDP anda. No se dice `blocked`, que haría que el servidor no ofrezca ningún enlace directo.
fn udp_works(n: NatType) -> NatType {
    if n == NatType::Blocked {
        NatType::Unknown
    } else {
        n
    }
}

fn sorted_ips(mut ips: Vec<IpAddr>) -> Vec<IpAddr> {
    ips.sort();
    ips.dedup();
    ips
}

enum Interrupt {
    Cancel,
    Shutdown,
}

enum FlowError {
    Interrupted(Interrupt),
    Failed(Error, Option<String>),
}

impl From<Error> for FlowError {
    fn from(e: Error) -> Self {
        FlowError::Failed(e, None)
    }
}

struct Actor {
    deps: Deps,
    rx: mpsc::Receiver<Command>,
    state: watch::Sender<ConnState>,
    session: Option<(Uuid, Session)>,
    active: Option<Active>,
    pending_shutdown: Option<oneshot::Sender<()>>,
    last_error: Option<(Error, Option<String>)>,
    /// Reloj monótono del actor (segundos para [`HubPath`]).
    epoch: Instant,
}

impl Actor {
    async fn run(mut self) {
        // Un túnel colgado de una ejecución anterior se baja al arrancar.
        if let Err(e) = self.deps.backend.down().await {
            warn!("[tunnel] limpieza inicial: {e}");
        }
        info!("[tunnel] backend: {}", self.deps.backend.describe());

        let mut stats_tick = interval(self.deps.timing.stats_every);
        stats_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut sync_tick = interval(self.deps.timing.sync_every);
        sync_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut beat_tick = interval(self.deps.timing.heartbeat_every);
        beat_tick.set_missed_tick_behavior(MissedTickBehavior::Skip);

        loop {
            if let Some(ack) = self.pending_shutdown.take() {
                self.teardown().await;
                let _ = ack.send(());
                return;
            }
            let cmd = if self.active.is_some() {
                tokio::select! {
                    c = self.rx.recv() => c,
                    _ = stats_tick.tick() => { self.on_stats().await; continue; }
                    _ = sync_tick.tick() => { self.on_sync().await; continue; }
                    _ = beat_tick.tick() => { self.on_heartbeat().await; continue; }
                }
            } else {
                self.rx.recv().await
            };
            match cmd {
                None => {
                    self.teardown().await;
                    return;
                }
                Some(Command::Connect) => {
                    if self.active.is_none() {
                        self.connect(None).await;
                        sync_tick.reset();
                        beat_tick.reset();
                    }
                }
                Some(Command::Disconnect) => self.teardown().await,
                Some(Command::Shutdown(ack)) => self.pending_shutdown = Some(ack),
            }
        }
    }

    fn set(&self, s: ConnState) {
        self.state.send_replace(s);
    }

    /// Ejecuta `fut` mientras atiende comandos: Disconnect/Shutdown lo interrumpen.
    async fn guarded<T>(&mut self, fut: impl std::future::Future<Output = T>) -> std::result::Result<T, Interrupt> {
        tokio::pin!(fut);
        loop {
            tokio::select! {
                r = &mut fut => return Ok(r),
                c = self.rx.recv() => match c {
                    Some(Command::Connect) => continue,
                    Some(Command::Disconnect) => return Err(Interrupt::Cancel),
                    Some(Command::Shutdown(ack)) => { self.pending_shutdown = Some(ack); return Err(Interrupt::Shutdown) }
                    None => return Err(Interrupt::Shutdown),
                }
            }
        }
    }

    async fn connect(&mut self, attempt: Option<u32>) -> bool {
        match self.connect_flow(attempt).await {
            Ok(()) => true,
            Err(FlowError::Interrupted(_)) => {
                let _ = self.deps.backend.down().await;
                self.set(ConnState::Disconnected);
                false
            }
            Err(FlowError::Failed(e, pk)) => {
                warn!("[connect] {:?}: {}", e.kind, e.message);
                let _ = self.deps.backend.down().await;
                if attempt.is_none() {
                    self.set(ConnState::Failed { kind: e.kind, message: e.message, client_public_key: pk });
                } else {
                    // En reconexión el llamador decide si reintentar.
                    self.last_error = Some((e, pk));
                }
                false
            }
        }
    }

    async fn connect_flow(&mut self, attempt: Option<u32>) -> std::result::Result<(), FlowError> {
        let profile = self
            .deps
            .store
            .lock()
            .unwrap()
            .active()
            .cloned()
            .ok_or_else(|| Error::new(ErrorKind::Profile, "Configurá un nodo antes de conectar."))?;
        let pid = profile.id;
        let step = |step| ConnState::Connecting { profile_id: pid, step, attempt };
        info!("[connect] nodo '{}' ({})", profile.name, profile.base_url);

        self.set(step(ConnectStep::Authenticating));
        let api = self.deps.api.for_profile(&profile)?;
        let session = self.session_for(&profile, &api, false).await?;

        self.set(step(ConnectStep::FetchingConfig));
        let raw = match self.guarded(api.fetch_config(&session)).await.map_err(FlowError::Interrupted)? {
            Err(e) if e.kind == ErrorKind::Auth => {
                // Token rechazado: un único login nuevo y reintento.
                let session = self.session_for(&profile, &api, true).await?;
                self.guarded(api.fetch_config(&session)).await.map_err(FlowError::Interrupted)??
            }
            other => other?,
        };
        let flags = ConfigFlags::from_json(&raw);
        if flags.session_expired {
            // Sin login silencioso con la contraseña guardada: la persona tiene que entrar de nuevo.
            self.forget_credentials(profile.id);
            return Err(Error::new(ErrorKind::SessionExpired, SESSION_EXPIRED_MESSAGE).into());
        }
        let (cfg, mut info) = self.build_config(&profile, &raw)?;
        info.session_expires_at = flags.session_expires_at.or(session.session_expires_at);
        if let Some(at) = info.session_expires_at {
            info!("[auth] la sesión del equipo vence el {}", at.format("%Y-%m-%d %H:%M UTC"));
        }
        // Versión del servidor, STUN y relay: no bloquea la conexión si no contesta.
        let mut settings = ClientSettings::default();
        if let Ok(Ok(st)) = tokio::time::timeout(Duration::from_secs(5), api.client_settings()).await {
            apply_versions(&mut info, &st);
            settings = st;
        }
        let pk = Some(cfg.client_public_key());
        info!("[connect] clave pública del equipo: {}", pk.as_deref().unwrap_or(""));

        // STUN antes de levantar el túnel: el puerto de WireGuard todavía está libre, así que
        // sale también su dirección pública (después lo tiene el túnel).
        let mut nat = NatState::default();
        if let (true, Some(port), Some(host)) = (profile.mesh, settings.stun_port, api_host(&profile.base_url)) {
            let traversal = self.deps.nat.clone();
            let r = self.guarded(traversal.stun(&host, port, cfg.listen_port)).await.map_err(FlowError::Interrupted)?;
            info!("[nat] tipo de NAT: {}{}", r.nat.as_str(), r.mapped.map(|a| format!(", dirección pública {a}")).unwrap_or_default());
            nat = NatState {
                nat_type: Some(r.nat),
                srflx: r.mapped,
                checked_at: Some(Instant::now()),
                ips: sorted_ips((self.deps.local_ips)()),
            };
        }

        // Relay: el nombre se resuelve ahora, antes de levantar el túnel (después el DNS puede
        // ir por adentro del túnel o el túnel estar caído). Se conecta a esas IPs y son esas las
        // que salen de los AllowedIPs.
        let current = self.session.as_ref().map(|(_, s)| s.clone()).unwrap_or_else(|| session.clone());
        let mut relay_req = Self::relay_request(&profile, &settings, &current);
        let mut relay_note: Option<&'static str> = None;
        if relay_req.is_some() {
            if let Some(why) = relay_unavailable(cfg!(windows), &cfg) {
                relay_note = Some(why);
                relay_req = None;
            }
        }
        if let Some(req) = relay_req.as_mut() {
            let traversal = self.deps.nat.clone();
            match self.guarded(traversal.resolve(&req.host, settings.relay_port.unwrap_or_default())).await.map_err(FlowError::Interrupted)? {
                Ok(addrs) => req.addrs = addrs,
                Err(e) => {
                    warn!("[relay] {e}: sin relay en esta conexión");
                    relay_req = None;
                }
            }
        }
        if let Some(req) = relay_req.as_mut() {
            match cfg.listen_port.or_else(free_udp_port) {
                Some(p) => req.wg_port = p,
                None => relay_req = None,
            }
        }

        self.set(step(ConnectStep::StartingTunnel));
        let backend = self.deps.backend.clone();
        self.guarded(backend.up(&cfg)).await.map_err(FlowError::Interrupted)??;

        self.set(step(ConnectStep::WaitingHandshake));
        let (token, token_rx) = watch::channel(current.access_token.clone());
        let mut relay_ok = relay_req.is_some();
        let mut path = HubPath::new(self.now_secs(), self.path_timing());
        let path_started = self.now_secs();
        let mut relay_note_shown: Option<&'static str> = None;
        let mut relay: Option<RelayHandle> = None;
        let mut deadline = Instant::now() + self.deps.timing.handshake_timeout;
        let stats = loop {
            let s = self.guarded(backend.stats()).await.map_err(FlowError::Interrupted)??;
            if let Some(s) = s.filter(|s| s.last_handshake_secs.is_some()) {
                break s;
            }
            // Sin handshake por UDP: la red puede estar bloqueándolo. Se prueba el relay TLS.
            // Sin handshake cuando correspondería el relay, pero acá no se puede usar: se avisa.
            if self.now_secs() >= path_started + self.deps.timing.relay_after.as_secs() {
                if let Some(why) = relay_note.take() {
                    warn!("[relay] {why}");
                    relay_note_shown = Some(why);
                }
            }
            if relay_ok && relay.is_none() && path.step(self.now_secs(), false, None, true) == Some(PathAction::UseRelay) {
                let req = relay_req.clone().expect("relay_ok");
                info!("[relay] sin handshake por UDP en {} s: se prueba el relay TLS ({} en {:?})", self.deps.timing.relay_after.as_secs(), req.host, req.addrs);
                let traversal = self.deps.nat.clone();
                match self.guarded(traversal.start_relay(req, token_rx.clone())).await.map_err(FlowError::Interrupted)? {
                    Ok(h) => {
                        let rcfg = relay_config(&cfg, h.local, h.wg_port, &h.remote_ips);
                        self.guarded(backend.up(&rcfg)).await.map_err(FlowError::Interrupted)??;
                        relay = Some(h);
                        deadline = Instant::now() + self.deps.timing.handshake_timeout;
                    }
                    Err(e) => {
                        warn!("[relay] no se pudo abrir: {e}");
                        relay_ok = false;
                    }
                }
            }
            if Instant::now() >= deadline {
                let msg = if relay.is_some() {
                    "El servidor no respondió ni por UDP ni por el relay TLS. Verificá que la clave pública del equipo esté dada de alta."
                } else {
                    relay_note_shown.or(relay_note).unwrap_or(
                        "El túnel se levantó pero el servidor no respondió. Verificá que la clave pública del equipo esté dada de alta y que el puerto UDP esté abierto.",
                    )
                };
                return Err(FlowError::Failed(Error::new(ErrorKind::NoHandshake, msg), pk));
            }
            self.guarded(sleep(Duration::from_secs(1))).await.map_err(FlowError::Interrupted)?;
        };
        if relay.is_some() {
            info!("[relay] conectado por el relay TLS: la red bloquea UDP");
            info.via_relay = true;
        } else {
            path = HubPath::new(self.now_secs(), self.path_timing());
            nat.nat_type = nat.nat_type.map(udp_works);
        }

        // Configuración aplicada (túnel + rutas + handshake): recién ahora se confirma.
        let _ = self.deps.store.lock().unwrap().set_revision(profile.id, info.revision);
        info.stats = Some(stats);
        info.mesh.nat_type = nat.nat_type;
        info!("[connect] conectado: {} rutas, endpoint {}", info.routes.len(), info.endpoint);
        self.set(ConnState::Connected(Box::new(info.clone())));
        let last_sample = Some((Instant::now(), stats.rx_bytes, stats.tx_bytes));
        let grace_until = Instant::now();
        let vpn_nets = cfg.allowed_ips.iter().chain(cfg.addresses.iter()).copied().collect();
        self.active = Some(Active {
            profile,
            api,
            conf_text: cfg.to_conf(),
            info,
            last_sample,
            grace_until,
            mesh: Mesh::default(),
            vpn_nets,
            tunnel_ips: cfg.addresses.iter().map(|n| n.addr()).collect(),
            wanted_processes: flags.processes,
            base_cfg: cfg,
            settings,
            path,
            relay,
            token,
            nat,
            firewall: None,
            inbound_applied: None,
            inbound_at: None,
        });
        // Primer latido (confirma la revisión aplicada) y primera vuelta del mesh, ya.
        self.on_heartbeat().await;
        Ok(())
    }

    /// Sesión válida para el nodo: memoria → almacén seguro → login con contraseña.
    async fn session_for(
        &mut self,
        profile: &Profile,
        api: &Arc<dyn ControlPlane>,
        force_login: bool,
    ) -> std::result::Result<Session, FlowError> {
        let now = chrono::Utc::now();
        // La fuente de verdad es el almacén seguro: si la UI cambió usuario o
        // contraseña, borró la sesión ahí y no hay que reutilizar la de memoria.
        let stored = self.stored_session(profile.id);
        if let Some(s) = stored.as_ref().filter(|s| !force_login && s.is_fresh(now)) {
            self.session = Some((profile.id, s.clone()));
            return Ok(s.clone());
        }
        // Token vencido o rechazado: con refresh token se renueva en /refresh, sin contraseña.
        // Si el servidor no renueva (401), la sesión terminó: hay que volver a iniciar sesión.
        if let Some(old) = stored.filter(|s| s.refresh_token.is_some()) {
            let rt = old.refresh_token.clone().expect("filtrado");
            match self.guarded(api.refresh(&rt)).await.map_err(FlowError::Interrupted)? {
                Ok(mut s) => {
                    info!("[auth] token renovado con /refresh");
                    if s.peer_id.is_none() {
                        s.peer_id = old.peer_id.clone();
                    }
                    if s.session_expires_at.is_none() {
                        s.session_expires_at = old.session_expires_at;
                    }
                    if s.refresh_token.is_none() {
                        s.refresh_token = old.refresh_token.clone();
                    }
                    if let Ok(json) = serde_json::to_string(&s) {
                        let _ = self.deps.secrets.set(profile.id, SecretKind::Session, &Secret::new(json));
                    }
                    self.session = Some((profile.id, s.clone()));
                    return Ok(s);
                }
                Err(e) if e.kind == ErrorKind::Unsupported => {
                    info!("[auth] el servidor no tiene /refresh (2.0): login con contraseña");
                }
                Err(e) if e.kind == ErrorKind::SessionExpired => {
                    self.forget_credentials(profile.id);
                    return Err(e.into());
                }
                // Red o servidor caído: se reintenta después, nunca con la contraseña.
                Err(e) => return Err(e.into()),
            }
        }
        let password = self
            .deps
            .secrets
            .get(profile.id, SecretKind::Password)?
            .filter(|p| !p.is_empty())
            .ok_or_else(|| Error::new(ErrorKind::Profile, "Falta la contraseña del nodo."))?;
        info!("[auth] login como '{}' ({})", profile.username, profile.auth_method.as_str());
        let mut tries = 0;
        let s = loop {
            match self.guarded(api.login(&profile.username, &password, profile.auth_method)).await.map_err(FlowError::Interrupted)? {
                Err(e) if e.kind == ErrorKind::SessionActive && tries < 3 => {
                    // NetLoom 2.0 rechaza el login durante 30 s después del último latido.
                    tries += 1;
                    let wait = self.deps.timing.session_busy_wait;
                    info!("[auth] el servidor ve una sesión activa; reintento {tries}/3 en {} s", wait.as_secs());
                    self.guarded(sleep(wait)).await.map_err(FlowError::Interrupted)?;
                }
                Err(e) if e.kind == ErrorKind::SessionActive => {
                    return Err(Error::new(
                        ErrorKind::SessionActive,
                        "Este usuario ya está conectado desde otro equipo. Desconectalo allá o pedile al administrador que libere la sesión.",
                    )
                    .into())
                }
                other => break other?,
            }
        };
        if let Ok(json) = serde_json::to_string(&s) {
            let _ = self.deps.secrets.set(profile.id, SecretKind::Session, &Secret::new(json));
        }
        self.session = Some((profile.id, s.clone()));
        Ok(s)
    }

    fn build_config(&mut self, profile: &Profile, raw: &serde_json::Value) -> Result<(TunnelConfig, ConnectedInfo)> {
        let sc = ServerConfig::from_json(raw)?;
        for w in &sc.warnings {
            warn!("[config] {w}");
        }
        let mut cfg = sc.tunnel.clone();
        if let Some(port) = profile.wg_port_override {
            cfg.endpoint.port = port;
        }
        let mtu = crate::profile::effective_mtu(profile.mtu_override, cfg.mtu);
        info!(
            "[mtu] {mtu} ({})",
            if profile.mtu_override.is_some() {
                "fijado en el nodo"
            } else if cfg.mtu.is_some() {
                "del servidor"
            } else {
                "por defecto"
            }
        );
        cfg.mtu = Some(mtu);
        cfg.listen_port = profile.mesh.then_some(profile.mesh_listen_port);
        let plan = plan_routes(&sc.server_allowed_ips, &profile.routing, &(self.deps.local_ips)(), cfg.tunnel_ip())?;
        for n in &plan.notes {
            info!("[rutas] {n}");
        }
        cfg.allowed_ips = plan.allowed_ips.clone();

        if let (Some(pid), Some((sid, s))) = (&sc.peer_id, self.session.as_mut()) {
            if *sid == profile.id && s.peer_id.is_none() {
                s.peer_id = Some(pid.clone());
            }
        }

        let mut notes = sc.warnings.clone();
        notes.extend(plan.notes.clone());
        let info = ConnectedInfo {
            profile_id: profile.id,
            profile_name: profile.name.clone(),
            tunnel_ip: cfg.tunnel_ip(),
            endpoint: cfg.endpoint.to_string(),
            since_unix: crate::tunnel::now_unix(),
            stats: None,
            rx_rate: 0,
            tx_rate: 0,
            routes: cfg.allowed_ips.iter().map(|n| n.to_string()).collect(),
            full_tunnel: profile.routing.full_tunnel,
            mtu,
            notes,
            dns: cfg.dns.iter().map(|d| d.to_string()).chain(cfg.dns_search.iter().cloned()).collect(),
            revision: sc.revision,
            mesh: MeshInfo {
                server_enabled: None,
                disabled_locally: !profile.mesh,
                listen_port: cfg.listen_port,
                links: Vec::new(),
                nat_type: None,
                firewall: false,
            },
            server_version: None,
            update_required: None,
            session_expires_at: None,
            via_relay: false,
        };
        Ok((cfg, info))
    }

    async fn on_stats(&mut self) {
        let stats = self.deps.backend.stats().await.ok().flatten();
        let stale = self.deps.timing.stale_handshake.as_secs();
        let in_grace = self.active.as_ref().is_some_and(|a| Instant::now() < a.grace_until);
        // Recién re-aplicada la config, el túnel puede no tener handshake todavía.
        let alive = stats.is_some_and(|s| match s.last_handshake_secs {
            Some(h) => h < stale,
            None => in_grace,
        });
        if alive {
            if let Some(a) = self.active.as_mut() {
                if let Some(s) = stats {
                    let now = Instant::now();
                    if let Some((t, rx, tx)) = a.last_sample {
                        let (rx_rate, tx_rate) = rates(now - t, rx, tx, &s);
                        a.info.rx_rate = rx_rate;
                        a.info.tx_rate = tx_rate;
                    }
                    a.last_sample = Some((now, s.rx_bytes, s.tx_bytes));
                }
                a.info.stats = stats;
                self.state.send_replace(ConnState::Connected(Box::new(a.info.clone())));
            }
            return;
        }
        let reason = if stats.is_none() { "El túnel dejó de existir." } else { "El servidor dejó de responder." };
        warn!("[watchdog] {reason}");
        let auto = self.deps.store.lock().unwrap().settings().auto_reconnect;
        if auto {
            self.reconnect(reason.to_owned()).await;
        } else {
            self.active = None;
            let _ = self.deps.backend.down().await;
            self.set(ConnState::Failed { kind: ErrorKind::Network, message: reason.into(), client_public_key: None });
        }
    }

    async fn reconnect(&mut self, reason: String) {
        let Some(active) = self.active.take() else { return };
        let pid = active.profile.id;
        let _ = self.deps.backend.down().await;
        let mut attempt = 1u32;
        loop {
            let wait = Duration::from_secs(2u64.saturating_pow(attempt.min(6))).min(self.deps.timing.backoff_max);
            self.set(ConnState::Reconnecting {
                profile_id: pid,
                attempt,
                retry_in_secs: wait.as_secs(),
                reason: reason.clone(),
            });
            if self.guarded(sleep(wait)).await.is_err() {
                let _ = self.deps.backend.down().await;
                self.set(ConnState::Disconnected);
                return;
            }
            self.last_error = None;
            if self.connect(Some(attempt)).await {
                info!("[watchdog] reconectado en el intento {attempt}");
                return;
            }
            if self.pending_shutdown.is_some() || matches!(*self.state.borrow(), ConnState::Disconnected) {
                return;
            }
            if let Some((e, pk)) = self.last_error.take() {
                if matches!(
                    e.kind,
                    ErrorKind::Auth | ErrorKind::Profile | ErrorKind::InvalidConfig | ErrorKind::Tls | ErrorKind::SessionExpired
                ) {
                    self.set(ConnState::Failed { kind: e.kind, message: e.message, client_public_key: pk });
                    return;
                }
            }
            attempt += 1;
        }
    }

    async fn on_sync(&mut self) {
        let Some(active) = self.active.as_ref() else { return };
        let (profile, api) = (active.profile.clone(), active.api.clone());
        let session = match self.session_for(&profile, &api, false).await {
            Ok(s) => s,
            Err(FlowError::Failed(e, _)) if e.kind == ErrorKind::SessionExpired => {
                self.expire_session().await;
                return;
            }
            Err(FlowError::Failed(e, _)) => {
                warn!("[sync] sesión: {e}");
                return;
            }
            Err(FlowError::Interrupted(i)) => {
                self.handle_interrupt(i).await;
                return;
            }
        };
        let rev = self.deps.store.lock().unwrap().revision(profile.id);
        let delta = match api.delta(&session, rev).await {
            Ok(d) if d.session_expired => {
                self.expire_session().await;
                return;
            }
            Ok(d) => d,
            Err(e) if e.kind == ErrorKind::SessionExpired => {
                self.expire_session().await;
                return;
            }
            Err(e) => {
                if e.kind == ErrorKind::Auth {
                    self.drop_access_token(profile.id);
                }
                warn!("[sync] delta: {e}");
                return;
            }
        };
        if !delta.has_changes {
            return;
        }
        info!("[sync] el servidor tiene cambios (revisión {:?})", delta.current_revision);
        let raw = match api.fetch_config(&session).await {
            Ok(raw) => raw,
            Err(e) if e.kind == ErrorKind::SessionExpired => {
                self.expire_session().await;
                return;
            }
            Err(e) => {
                warn!("[sync] nueva config rechazada: {e}");
                return;
            }
        };
        // Vencida, la config llega sin rutas: se mira antes de validarla.
        let flags = ConfigFlags::from_json(&raw);
        if flags.session_expired {
            self.expire_session().await;
            return;
        }
        let (cfg, mut info) = match self.build_config(&profile, &raw) {
            Ok(x) => x,
            Err(e) => {
                warn!("[sync] nueva config rechazada: {e}");
                return;
            }
        };
        if let Some(a) = self.active.as_mut() {
            info.server_version = a.info.server_version.clone();
            info.update_required = a.info.update_required.clone();
            info.session_expires_at = flags.session_expires_at.or(session.session_expires_at);
            if a.info.session_expires_at != info.session_expires_at {
                a.info.session_expires_at = info.session_expires_at;
                self.state.send_replace(ConnState::Connected(Box::new(a.info.clone())));
            }
            if flags.processes.is_some() {
                a.wanted_processes = flags.processes;
            }
        }
        let changed = self.active.as_ref().is_some_and(|a| a.conf_text != cfg.to_conf());
        if !changed {
            return;
        }
        info!("[sync] aplicando nueva configuración");
        // Con el relay en uso, la config nueva también va por el relay.
        let applied = match self.active.as_ref().filter(|a| a.path.via_relay()).and_then(|a| a.relay.as_ref()) {
            Some(h) => relay_config(&cfg, h.local, h.wg_port, &h.remote_ips),
            None => cfg.clone(),
        };
        if let Err(e) = self.deps.backend.up(&applied).await {
            warn!("[sync] no se pudo aplicar: {e}");
            self.reconnect("No se pudo aplicar la nueva configuración.".into()).await;
            return;
        }
        let _ = self.deps.store.lock().unwrap().set_revision(profile.id, info.revision);
        if let Some(a) = self.active.as_mut() {
            info.since_unix = a.info.since_unix;
            a.grace_until = Instant::now() + self.deps.timing.handshake_timeout;
            a.last_sample = None;
            a.conf_text = cfg.to_conf();
            // La interfaz se recreó sin los peers directos: el mesh arranca de cero.
            a.mesh.forget();
            a.inbound_applied = None;
            a.vpn_nets = cfg.allowed_ips.iter().chain(cfg.addresses.iter()).copied().collect();
            a.tunnel_ips = cfg.addresses.iter().map(|n| n.addr()).collect();
            info.via_relay = a.info.via_relay;
            info.mesh.nat_type = a.info.mesh.nat_type;
            info.mesh.firewall = a.info.mesh.firewall;
            a.base_cfg = cfg;
            a.info = info;
            self.state.send_replace(ConnState::Connected(Box::new(a.info.clone())));
        }
        // Confirmación de la revisión aplicada y mesh de nuevo, sin esperar el latido.
        self.on_heartbeat().await;
    }

    /// Latido al servidor (con la revisión aplicada) y una vuelta del mesh.
    async fn on_heartbeat(&mut self) {
        let Some(active) = self.active.as_ref() else { return };
        let api = active.api.clone();
        let profile = active.profile.clone();
        let stats = active.info.stats;
        let revision = active.info.revision;
        // Renueva el token si venció: /refresh (2.1) o, en un servidor 2.0, login.
        let session = match self.session_for(&profile, &api, false).await {
            Ok(s) => s,
            Err(FlowError::Failed(e, _)) if e.kind == ErrorKind::SessionExpired => {
                self.expire_session().await;
                return;
            }
            Err(FlowError::Failed(e, _)) => {
                warn!("[api] latido: sesión: {e}");
                return;
            }
            Err(FlowError::Interrupted(i)) => {
                self.handle_interrupt(i).await;
                return;
            }
        };
        let report = StatusReport {
            status: TunnelStatus::Connected,
            applied_revision: Some(revision),
            bytes_sent: stats.map(|s| s.tx_bytes),
            bytes_received: stats.map(|s| s.rx_bytes),
            posture: self.posture_report(),
        };
        let reply: HeartbeatReply = match api.report_status(&session, &report).await {
            Ok(r) => r,
            Err(e) if e.kind == ErrorKind::SessionExpired => {
                self.expire_session().await;
                return;
            }
            Err(e) => {
                if e.kind == ErrorKind::Auth {
                    // Token rechazado: el próximo pedido lo renueva (con /refresh si hay).
                    self.drop_access_token(profile.id);
                }
                warn!("[api] latido: {e}");
                return;
            }
        };
        if reply.session_expired {
            self.expire_session().await;
            return;
        }
        if let (Some(list), Some(a)) = (reply.processes, self.active.as_mut()) {
            if a.wanted_processes.as_ref() != Some(&list) {
                info!("[postura] el servidor pide {} procesos", list.len());
            }
            a.wanted_processes = Some(list);
        }
        if let Some(a) = self.active.as_ref() {
            if a.token.borrow().expose() != session.access_token.expose() {
                a.token.send_replace(session.access_token.clone());
            }
        }
        if !self.hub_path_round(&profile, &session).await {
            return;
        }
        if !profile.mesh || self.active.as_ref().map_or(true, |a| self.mesh_unsupported(a)) {
            return;
        }
        self.mesh_round(&api, &session, &profile).await;
    }

    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    fn path_timing(&self) -> PathTiming {
        let t = &self.deps.timing;
        PathTiming { relay_after: t.relay_after.as_secs(), probe_every: t.relay_probe_every.as_secs(), probe_max: 3600 }
    }

    /// Relay del hub, si el servidor lo ofrece y el nodo va por HTTPS (el relay es TLS).
    fn relay_request(profile: &Profile, settings: &ClientSettings, session: &Session) -> Option<RelayRequest> {
        settings.relay_port?;
        if profile.is_plain_http() {
            return None;
        }
        let peer_id = if settings.relay_peer { session.peer_id.as_deref().and_then(|p| p.parse().ok()) } else { None };
        Some(RelayRequest { host: api_host(&profile.base_url)?, addrs: Vec::new(), wg_port: 0, tls: profile.tls.clone(), peer_id })
    }

    /// Con el relay en uso: cada tanto se prueba si UDP volvió. Devuelve `false` si el túnel
    /// se cayó (reconexión en curso).
    async fn hub_path_round(&mut self, profile: &Profile, session: &Session) -> bool {
        let Some(a) = self.active.as_ref() else { return false };
        if a.path.mode() == PathMode::Udp {
            return true;
        }
        let now = self.now_secs();
        let stale = self.deps.timing.stale_handshake.as_secs();
        let stats = self.deps.backend.stats().await.ok().flatten();
        let handshake = stats.and_then(|s| s.last_handshake_secs).is_some_and(|h| h < stale);
        // Relay sin handshake: lo resuelve el watchdog (reconecta), no se alterna sin fin.
        if a.path.mode() == PathMode::Relay && !handshake {
            return true;
        }
        let udp_ok = if a.path.probe_due(now) {
            match (a.settings.stun_port, api_host(&profile.base_url)) {
                (Some(port), Some(host)) => {
                    let r = self.deps.nat.stun(&host, port, None).await;
                    info!("[relay] prueba de UDP con el hub: {}", if r.reachable { "contesta" } else { "sigue bloqueado" });
                    Some(r.reachable)
                }
                _ => None,
            }
        } else {
            None
        };
        let relay_ok = Self::relay_request(profile, &a.settings, session).is_some();
        let Some(a) = self.active.as_mut() else { return false };
        let action = a.path.step(now, handshake, udp_ok, relay_ok);
        let cfg = match action {
            Some(PathAction::UseUdp) => {
                info!("[relay] se prueba volver a UDP");
                a.base_cfg.clone()
            }
            Some(PathAction::UseRelay) => match a.relay.as_ref() {
                Some(h) => {
                    info!("[relay] UDP no anda: vuelve al relay");
                    relay_config(&a.base_cfg, h.local, h.wg_port, &h.remote_ips)
                }
                None => return true,
            },
            None => {
                if a.path.mode() == PathMode::Udp && a.relay.take().is_some() {
                    info!("[relay] UDP volvió: se cierra el relay");
                    a.info.via_relay = false;
                    self.state.send_replace(ConnState::Connected(Box::new(a.info.clone())));
                }
                return true;
            }
        };
        a.info.via_relay = action == Some(PathAction::UseRelay);
        self.reapply(cfg).await
    }

    /// Vuelve a levantar el túnel con otro camino al hub. `false` si falló: el túnel quedó
    /// abajo y el watchdog reconecta en el próximo segundo (acá no, para no anidar conexiones).
    async fn reapply(&mut self, cfg: TunnelConfig) -> bool {
        if let Err(e) = self.deps.backend.up(&cfg).await {
            warn!("[relay] no se pudo cambiar el camino al hub: {e}");
            let _ = self.deps.backend.down().await;
            if let Some(a) = self.active.as_mut() {
                a.grace_until = Instant::now();
            }
            return false;
        }
        if let Some(a) = self.active.as_mut() {
            a.grace_until = Instant::now() + self.deps.timing.handshake_timeout;
            a.last_sample = None;
            a.mesh.forget();
            a.inbound_applied = None;
            a.info.mesh.links.clear();
            self.state.send_replace(ConnState::Connected(Box::new(a.info.clone())));
        }
        true
    }

    /// STUN de nuevo cada `nat_every` o si cambiaron las IPs del equipo. Con el túnel arriba,
    /// desde un puerto efímero (el de WireGuard lo tiene el túnel): da el tipo de NAT, no la
    /// dirección del puerto de WireGuard.
    async fn refresh_nat(&mut self, profile: &Profile) {
        let Some(a) = self.active.as_ref() else { return };
        let (Some(port), Some(host)) = (a.settings.stun_port, api_host(&profile.base_url)) else { return };
        let ips = sorted_ips((self.deps.local_ips)());
        let moved = ips != a.nat.ips;
        let due = moved || a.nat.checked_at.map_or(true, |t| t.elapsed() >= self.deps.timing.nat_every);
        if !due || a.path.mode() != PathMode::Udp {
            return;
        }
        // Con túnel completo el STUN saldría por el propio túnel: no se puede medir.
        let measured = if profile.routing.full_tunnel {
            moved.then_some(NatType::Unknown)
        } else {
            Some(udp_works(self.deps.nat.stun(&host, port, None).await.nat))
        };
        let Some(a) = self.active.as_mut() else { return };
        if moved {
            a.nat.srflx = None; // era de la red anterior
            info!("[nat] cambió la red del equipo");
        }
        if let Some(n) = measured {
            if a.nat.nat_type != Some(n) {
                info!("[nat] tipo de NAT: {}", n.as_str());
            }
            a.nat.nat_type = Some(n);
            a.info.mesh.nat_type = Some(n);
        }
        a.nat.checked_at = Some(Instant::now());
        a.nat.ips = ips;
    }

    /// Postura para el latido: la última leída ([`crate::posture::spawn_collector`]) más las redes
    /// locales y los procesos que pide el servidor, leídos ahora.
    fn posture_report(&self) -> Option<crate::posture::Posture> {
        use crate::posture::{local_networks, match_processes};
        let mut p = self.deps.posture.borrow().clone()?;
        let a = self.active.as_ref()?;
        let probe = &self.deps.probe;
        p.local_networks = Some(local_networks(&(probe.interfaces)(), &[crate::tunnel::INTERFACE], &a.tunnel_ips));
        p.processes = match a.wanted_processes.as_deref() {
            Some(wanted) if !wanted.is_empty() => (probe.processes)().map(|running| match_processes(wanted, &running, probe.rules)),
            _ => None,
        };
        Some(p)
    }

    /// El access token no sirve más: se marca vencido pero se guarda el refresh token, así la
    /// renovación sigue yendo por `/refresh` y no por la contraseña.
    fn drop_access_token(&mut self, profile_id: Uuid) {
        self.session = None;
        let stored = self.stored_session(profile_id);
        match stored {
            Some(mut s) if s.refresh_token.is_some() => {
                s.expires_at = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH;
                if let Ok(json) = serde_json::to_string(&s) {
                    let _ = self.deps.secrets.set(profile_id, SecretKind::Session, &Secret::new(json));
                }
            }
            _ => {
                let _ = self.deps.secrets.delete(profile_id, SecretKind::Session);
            }
        }
    }

    fn stored_session(&self, profile_id: Uuid) -> Option<Session> {
        let raw = self.deps.secrets.get(profile_id, SecretKind::Session).ok()??;
        serde_json::from_str::<Session>(raw.expose()).ok()
    }

    /// Borra la sesión y la contraseña guardadas del nodo: después de un vencimiento, entrar
    /// de nuevo es algo que hace la persona, no la app.
    fn forget_credentials(&mut self, profile_id: Uuid) {
        warn!("[auth] la sesión del equipo venció en el servidor: hay que volver a iniciar sesión");
        self.session = None;
        let _ = self.deps.secrets.delete(profile_id, SecretKind::Session);
        let _ = self.deps.secrets.delete(profile_id, SecretKind::Password);
    }

    /// La sesión del equipo venció: túnel abajo, credenciales borradas y a la pantalla de login.
    async fn expire_session(&mut self) {
        let Some(pid) = self.active.as_ref().map(|a| a.profile.id) else { return };
        self.teardown().await;
        self.forget_credentials(pid);
        self.set(ConnState::Failed { kind: ErrorKind::SessionExpired, message: SESSION_EXPIRED_MESSAGE.into(), client_public_key: None });
    }

    /// Un servidor 1.x (o un backend sin mesh, como Android por ahora) no tiene mesh:
    /// no se le vuelve a preguntar en esta conexión.
    fn mesh_unsupported(&self, a: &Active) -> bool {
        a.info.notes.iter().any(|n| n == MESH_UNSUPPORTED_NOTE || n == MESH_LOCAL_UNSUPPORTED_NOTE)
    }

    async fn mesh_round(&mut self, api: &Arc<dyn ControlPlane>, session: &Session, profile: &Profile) {
        self.refresh_nat(profile).await;
        // Firewall local: se prueba una vez por conexión (tabla vacía). Si no se puede, el
        // equipo no dice que filtra y el servidor solo ofrece pares con acceso total.
        if self.active.as_ref().is_some_and(|a| a.firewall.is_none()) {
            let r = self.deps.backend.apply_inbound(&[]).await;
            match &r {
                Ok(()) => info!("[firewall] las reglas del mesh se aplican en el equipo"),
                Err(e) => info!("[firewall] sin firewall local para el mesh ({e}): solo enlaces con acceso total"),
            }
            if let Some(a) = self.active.as_mut() {
                a.firewall = Some(r.is_ok());
                a.inbound_applied = r.is_ok().then(Vec::new);
                a.inbound_at = Some(Instant::now());
                a.info.mesh.firewall = r.is_ok();
            }
        } else {
            self.check_inbound().await;
        }
        let Some(a) = self.active.as_ref() else { return };
        let port = a.info.mesh.listen_port.unwrap_or(profile.mesh_listen_port);
        let host = local_candidates(&(self.deps.local_ips)(), &a.vpn_nets, port);
        let cone = a.nat.nat_type == Some(NatType::Cone);
        let candidates = MeshCandidates {
            listen_port: port,
            local_endpoints: with_srflx(host, a.nat.srflx.filter(|_| cone)),
            firewall: a.firewall == Some(true),
            // Por el relay no hay UDP: ningún enlace directo puede andar.
            nat_type: if a.path.mode() != PathMode::Udp { NatType::Blocked } else { a.nat.nat_type.unwrap_or_default() },
        };
        let plan = match api.mesh_candidates(session, &candidates).await {
            Ok(()) => api.mesh_plan(session).await,
            Err(e) => Err(e),
        };
        let plan = match plan {
            Ok(p) => p,
            Err(e) if e.kind == ErrorKind::Unsupported => {
                info!("[mesh] el servidor no tiene mesh (NetLoom 1.x)");
                if let Some(a) = self.active.as_mut() {
                    a.info.mesh.server_enabled = Some(false);
                    a.info.notes.push(MESH_UNSUPPORTED_NOTE.into());
                }
                return;
            }
            Err(e) => {
                warn!("[mesh] {e}");
                return;
            }
        };
        for w in &plan.warnings {
            warn!("[mesh] {w}");
        }
        let handshakes = if plan.enabled {
            match self.deps.backend.peer_handshakes().await {
                Ok(h) => h,
                Err(e) if e.kind == ErrorKind::Unsupported => {
                    info!("[mesh] {e}");
                    if let Some(a) = self.active.as_mut() {
                        a.info.notes.push(MESH_LOCAL_UNSUPPORTED_NOTE.into());
                    }
                    return;
                }
                Err(e) => {
                    warn!("[mesh] no se pudieron leer los handshakes: {e}");
                    return;
                }
            }
        } else {
            Default::default()
        };
        let Some(a) = self.active.as_mut() else { return };
        let was_enabled = a.info.mesh.server_enabled;
        a.info.mesh.server_enabled = Some(plan.enabled);
        let mut peers = if plan.enabled { plan.peers } else { Vec::new() };
        if a.firewall != Some(true) {
            // Sin firewall local no se puede limitar lo que entra por un enlace directo.
            let before = peers.len();
            peers.retain(|p| p.inbound.is_all());
            if peers.len() < before {
                info!("[mesh] {} pares con acceso parcial siguen por el hub (sin firewall local)", before - peers.len());
            }
        }
        let (actions, direct, relayed, events) = if plan.enabled {
            let r = a.mesh.reconcile(&peers, &handshakes, crate::tunnel::now_unix());
            (r.actions, r.direct, r.relayed, r.events)
        } else {
            if was_enabled == Some(true) {
                info!("[mesh] el servidor apagó el mesh: todo vuelve por el hub");
            }
            (a.mesh.clear(), Vec::new(), Vec::new(), Vec::new())
        };
        for ev in &events {
            info!("[mesh] {ev}");
        }
        // Primero se quitan los enlaces, después se cambian las reglas y recién ahí se arman los
        // nuevos: un enlace directo nunca existe sin su filtro.
        let (removes, rest): (Vec<MeshAction>, Vec<MeshAction>) = actions.into_iter().partition(|a| matches!(a, MeshAction::Remove { .. }));
        let mut failed = false;
        for act in &removes {
            if let Err(e) = self.deps.backend.apply_mesh(act).await {
                warn!("[mesh] no se pudo aplicar {act:?}: {e}");
                failed = true;
                break;
            }
        }
        if !failed && !self.apply_inbound_rules(&peers).await {
            failed = true;
        }
        if !failed {
            for act in &rest {
                if let Err(e) = self.deps.backend.apply_mesh(act).await {
                    warn!("[mesh] no se pudo aplicar {act:?}: {e}");
                    failed = true;
                    break;
                }
            }
        }
        let Some(a) = self.active.as_mut() else { return };
        if failed {
            // Estado incierto: se quitan los enlaces directos y se reintenta en el próximo latido.
            for act in a.mesh.clear() {
                let _ = self.deps.backend.apply_mesh(&act).await;
            }
        }
        a.info.mesh.links = a.mesh.view();
        self.state.send_replace(ConnState::Connected(Box::new(a.info.clone())));
        if plan.enabled {
            if let Err(e) = api.mesh_status(session, &direct, &relayed).await {
                warn!("[mesh] estado: {e}");
            }
        }
    }

    /// Las reglas aplicadas siguen en el firewall: alguien pudo borrar la tabla por fuera
    /// (`nft flush ruleset`, un reinicio del firewall, otra herramienta). Se pregunta en cada
    /// ronda (barato); si el backend no sabe contestar, se reaplican cada `nat_every`. Si faltan,
    /// se reaplican; si no se puede, se dejan de prometer y se quitan los enlaces directos.
    async fn check_inbound(&mut self) {
        let Some(a) = self.active.as_ref() else { return };
        if a.firewall != Some(true) {
            return;
        }
        let Some(rules) = a.inbound_applied.clone() else { return };
        let due = a.inbound_at.map_or(true, |t| t.elapsed() >= self.deps.timing.nat_every);
        let missing = match self.deps.backend.inbound_present().await {
            Ok(true) => return,
            Ok(false) => {
                warn!("[firewall] las reglas del mesh ya no están en el firewall: se vuelven a aplicar");
                true
            }
            Err(_) if due => false,
            Err(_) => return,
        };
        let r = self.deps.backend.apply_inbound(&rules).await;
        let Some(a) = self.active.as_mut() else { return };
        match r {
            Ok(()) => a.inbound_at = Some(Instant::now()),
            Err(e) => {
                warn!("[firewall] no se pudieron {} las reglas del mesh: {e}; los enlaces directos se quitan", if missing { "reponer" } else { "reaplicar" });
                a.firewall = Some(false);
                a.inbound_applied = None;
                a.info.mesh.firewall = false;
                for act in a.mesh.clear() {
                    let _ = self.deps.backend.apply_mesh(&act).await;
                }
                a.info.mesh.links = a.mesh.view();
            }
        }
    }

    /// Aplica las reglas `inbound` de los pares si cambiaron. `false` si falló: entonces el
    /// equipo deja de decir que filtra y se quitan los enlaces (el próximo latido los rearma
    /// solo con pares de acceso total).
    async fn apply_inbound_rules(&mut self, peers: &[crate::mesh::MeshPeer]) -> bool {
        let Some(a) = self.active.as_ref() else { return true };
        if a.firewall != Some(true) {
            return true;
        }
        let rules = crate::firewall::normalize(peers.iter().map(|p| InboundRule { tunnel_ip: p.tunnel_ip, access: p.inbound.clone() }).collect());
        if a.inbound_applied.as_ref() == Some(&rules) {
            return true;
        }
        match self.deps.backend.apply_inbound(&rules).await {
            Ok(()) => {
                if let Some(a) = self.active.as_mut() {
                    a.inbound_applied = Some(rules);
                    a.inbound_at = Some(Instant::now());
                }
                true
            }
            Err(e) => {
                warn!("[firewall] no se pudieron aplicar las reglas del mesh: {e}");
                if let Some(a) = self.active.as_mut() {
                    a.firewall = Some(false);
                    a.inbound_applied = None;
                    a.info.mesh.firewall = false;
                }
                false
            }
        }
    }

    async fn handle_interrupt(&mut self, i: Interrupt) {
        match i {
            Interrupt::Cancel => self.teardown().await,
            Interrupt::Shutdown => {} // el loop principal termina
        }
    }

    /// Baja el túnel y avisa al servidor. Idempotente.
    async fn teardown(&mut self) {
        let had = self.active.take();
        if had.is_none() && matches!(*self.state.borrow(), ConnState::Disconnected) {
            return;
        }
        self.set(ConnState::Disconnecting);
        if let Err(e) = self.deps.backend.down().await {
            warn!("[disconnect] {e}");
        }
        if let (Some(a), Some((_, s))) = (had, self.session.clone()) {
            let notify = async {
                let _ = a.api.report_status(&s, &StatusReport::new(TunnelStatus::Disconnected)).await;
                let _ = a.api.disconnect(&s).await;
            };
            let _ = tokio::time::timeout(Duration::from_secs(4), notify).await;
        }
        info!("[disconnect] túnel abajo");
        self.set(ConnState::Disconnected);
    }
}

#[cfg(test)]
mod rate_tests {
    use super::*;

    #[test]
    fn velocidad_por_segundo_y_contadores_reiniciados() {
        let s = TunnelStats { rx_bytes: 3_000, tx_bytes: 500, last_handshake_secs: Some(1) };
        assert_eq!(rates(Duration::from_secs(2), 1_000, 100, &s), (1_000, 200));
        // El túnel se recreó y los contadores volvieron a cero: no hay velocidad negativa.
        assert_eq!(rates(Duration::from_secs(1), 10_000, 10_000, &s), (0, 0));
    }
}

#[cfg(test)]
mod relay_tests {
    use super::*;

    fn cfg(allowed: &[&str]) -> TunnelConfig {
        let mut t = crate::wgconf::ServerConfig::from_json(&serde_json::json!({
            "peer": {"private_key": "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "address": "100.79.0.6/32"},
            "server": {"public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "endpoint": "vpn.example.com:51820"},
        }))
        .unwrap()
        .tunnel;
        t.allowed_ips = allowed.iter().map(|n| n.parse().unwrap()).collect();
        t
    }

    fn nets(c: &TunnelConfig) -> Vec<String> {
        c.allowed_ips.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn relay_config_points_at_the_proxy_from_the_tunnel_port() {
        let local: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
        // Split tunnel: la IP del hub no está en los AllowedIPs; no cambia nada más.
        let split = cfg(&["100.79.0.0/16", "10.10.10.0/24"]);
        let r = relay_config(&split, local, 51999, &["203.0.113.1".parse().unwrap()]);
        assert_eq!((r.endpoint.host.as_str(), r.endpoint.port), ("127.0.0.1", 40000));
        assert_eq!(r.listen_port, Some(51999));
        assert_eq!(nets(&r), nets(&split));
        // Una IP del relay adentro de una red ruteada: sale exactamente esa /32.
        let r = relay_config(&cfg(&["203.0.113.0/30"]), local, 51999, &["203.0.113.1".parse().unwrap()]);
        assert_eq!(nets(&r), ["203.0.113.0/32", "203.0.113.2/31"]);
    }

    #[test]
    fn full_tunnel_excludes_exactly_the_relay_ips() {
        let local: std::net::SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let full = cfg(&["0.0.0.0/0", "::/0"]);
        let ips: Vec<IpAddr> = vec!["203.0.113.1".parse().unwrap(), "2001:db8::1".parse().unwrap()];
        let r = relay_config(&full, local, 51999, &ips);
        // Todo lo demás sigue por el túnel: solo esas dos direcciones quedan afuera.
        for ip in &ips {
            assert!(!r.allowed_ips.iter().any(|n| n.contains(ip)), "{ip} sigue adentro");
        }
        for inside in ["203.0.113.0", "203.0.113.2", "8.8.8.8", "0.0.0.0", "255.255.255.255", "2001:db8::2", "::"] {
            let ip: IpAddr = inside.parse().unwrap();
            assert!(r.allowed_ips.iter().any(|n| n.contains(&ip)), "{inside} quedó afuera");
        }
        // 32 redes para cubrir IPv4 menos una dirección y 128 para IPv6.
        assert_eq!(r.allowed_ips.len(), 32 + 128);
    }

    #[test]
    fn no_relay_on_windows_with_the_full_tunnel() {
        let full = cfg(&["0.0.0.0/0"]);
        let full6 = cfg(&["100.79.0.0/16", "::/0"]);
        let split = cfg(&["100.79.0.0/16"]);
        assert_eq!(relay_unavailable(true, &full), Some(RELAY_WINDOWS_FULL_TUNNEL));
        assert_eq!(relay_unavailable(true, &full6), Some(RELAY_WINDOWS_FULL_TUNNEL));
        assert_eq!(relay_unavailable(true, &split), None);
        // Linux y macOS sí: el tráfico a la IP del hub sale por fuera mientras dura el relay.
        assert_eq!(relay_unavailable(false, &full), None);
        assert!(RELAY_WINDOWS_FULL_TUNNEL.starts_with("UDP bloqueado: el relay no está disponible"));
    }
}
