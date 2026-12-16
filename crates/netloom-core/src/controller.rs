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

use crate::api::{ConfigFlags, ControlPlane, ControlPlaneFactory, HeartbeatReply, Session, StatusReport, TunnelStatus, SESSION_EXPIRED_MESSAGE};
use crate::error::{Error, ErrorKind, Result};
use crate::mesh::{local_candidates, Mesh, MeshLinkView};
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
    let actor = Actor { deps, rx, state: state_tx, session: None, active: None, pending_shutdown: None, last_error: None };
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
        // Versión del servidor: no bloquea la conexión si no contesta.
        if let Ok(Ok(st)) = tokio::time::timeout(Duration::from_secs(5), api.client_settings()).await {
            apply_versions(&mut info, &st);
        }
        let pk = Some(cfg.client_public_key());
        info!("[connect] clave pública del equipo: {}", pk.as_deref().unwrap_or(""));

        self.set(step(ConnectStep::StartingTunnel));
        let backend = self.deps.backend.clone();
        self.guarded(backend.up(&cfg)).await.map_err(FlowError::Interrupted)??;

        self.set(step(ConnectStep::WaitingHandshake));
        let deadline = Instant::now() + self.deps.timing.handshake_timeout;
        let stats = loop {
            let s = self.guarded(backend.stats()).await.map_err(FlowError::Interrupted)??;
            if let Some(s) = s.filter(|s| s.last_handshake_secs.is_some()) {
                break s;
            }
            if Instant::now() >= deadline {
                return Err(FlowError::Failed(
                    Error::new(
                        ErrorKind::NoHandshake,
                        "El túnel se levantó pero el servidor no respondió. Verificá que la clave pública del equipo esté dada de alta y que el puerto UDP esté abierto.",
                    ),
                    pk,
                ));
            }
            self.guarded(sleep(Duration::from_secs(1))).await.map_err(FlowError::Interrupted)?;
        };

        // Configuración aplicada (túnel + rutas + handshake): recién ahora se confirma.
        let _ = self.deps.store.lock().unwrap().set_revision(profile.id, info.revision);
        info.stats = Some(stats);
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
        if !force_login {
            // La fuente de verdad es el almacén seguro: si la UI cambió usuario o
            // contraseña, borró la sesión ahí y no hay que reutilizar la de memoria.
            if let Ok(Some(raw)) = self.deps.secrets.get(profile.id, SecretKind::Session) {
                if let Ok(s) = serde_json::from_str::<Session>(raw.expose()) {
                    if s.is_fresh(now) {
                        self.session = Some((profile.id, s.clone()));
                        return Ok(s);
                    }
                }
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
            },
            server_version: None,
            update_required: None,
            session_expires_at: None,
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
                    self.session = None;
                    let _ = self.deps.secrets.delete(profile.id, SecretKind::Session);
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
        if let Err(e) = self.deps.backend.up(&cfg).await {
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
            a.vpn_nets = cfg.allowed_ips.iter().chain(cfg.addresses.iter()).copied().collect();
            a.tunnel_ips = cfg.addresses.iter().map(|n| n.addr()).collect();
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
        // Renueva el token si venció (NetLoom 2.0 no tiene refresh para clientes: es un login).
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
                    // Token vencido: el próximo sync hace login de nuevo.
                    self.session = None;
                    let _ = self.deps.secrets.delete(profile.id, SecretKind::Session);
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
        if !profile.mesh || self.active.as_ref().map_or(true, |a| self.mesh_unsupported(a)) {
            return;
        }
        self.mesh_round(&api, &session, &profile).await;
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
        let (port, vpn_nets) = match self.active.as_ref() {
            Some(a) => (a.info.mesh.listen_port.unwrap_or(profile.mesh_listen_port), a.vpn_nets.clone()),
            None => return,
        };
        let candidates = local_candidates(&(self.deps.local_ips)(), &vpn_nets, port);
        let plan = match api.mesh_candidates(session, port, &candidates).await {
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
        let (actions, direct, relayed, events) = if plan.enabled {
            let r = a.mesh.reconcile(&plan.peers, &handshakes, crate::tunnel::now_unix());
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
        let mut failed = false;
        for act in &actions {
            if let Err(e) = self.deps.backend.apply_mesh(act).await {
                warn!("[mesh] no se pudo aplicar {act:?}: {e}");
                failed = true;
                break;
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
