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

use crate::api::{ControlPlane, ControlPlaneFactory, Session, TunnelStatus};
use crate::error::{Error, ErrorKind, Result};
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
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum ConnState {
    Disconnected,
    Connecting { profile_id: Uuid, step: ConnectStep, attempt: Option<u32> },
    Connected(ConnectedInfo),
    Reconnecting { profile_id: Uuid, attempt: u32, retry_in_secs: u64, reason: String },
    Disconnecting,
    Failed { kind: ErrorKind, message: String, client_public_key: Option<String> },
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
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            handshake_timeout: Duration::from_secs(30),
            stats_every: Duration::from_secs(1),
            sync_every: Duration::from_secs(60),
            stale_handshake: Duration::from_secs(180),
            backoff_max: Duration::from_secs(60),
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
        let (cfg, info) = self.build_config(&profile, &raw)?;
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

        let session = self.session.as_ref().map(|(_, s)| s.clone());
        if let Some(s) = &session {
            if let Err(e) = api.report_status(s, TunnelStatus::Connected).await {
                warn!("[api] report_status: {e}");
            }
        }
        let mut info = info;
        info.stats = Some(stats);
        info!("[connect] conectado: {} rutas, endpoint {}", info.routes.len(), info.endpoint);
        self.set(ConnState::Connected(info.clone()));
        let last_sample = Some((Instant::now(), stats.rx_bytes, stats.tx_bytes));
        let grace_until = Instant::now();
        self.active = Some(Active { profile, api, conf_text: cfg.to_conf(), info, last_sample, grace_until });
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
        info!("[auth] login como '{}'", profile.username);
        let s = self
            .guarded(api.login(&profile.username, &password, &profile.device_name))
            .await
            .map_err(FlowError::Interrupted)??;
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
        let _ = self.deps.store.lock().unwrap().set_revision(profile.id, sc.revision);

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
                self.state.send_replace(ConnState::Connected(a.info.clone()));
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
                if matches!(e.kind, ErrorKind::Auth | ErrorKind::Profile | ErrorKind::InvalidConfig | ErrorKind::Tls) {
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
            Ok(d) => d,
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
        let applied = async {
            let raw = api.fetch_config(&session).await?;
            let (cfg, info) = self.build_config(&profile, &raw)?;
            Ok::<_, Error>((cfg, info))
        }
        .await;
        let (cfg, mut info) = match applied {
            Ok(x) => x,
            Err(e) => {
                warn!("[sync] nueva config rechazada: {e}");
                return;
            }
        };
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
        if let Some(a) = self.active.as_mut() {
            info.since_unix = a.info.since_unix;
            a.grace_until = Instant::now() + self.deps.timing.handshake_timeout;
            a.last_sample = None;
            a.conf_text = cfg.to_conf();
            a.info = info;
            self.state.send_replace(ConnState::Connected(a.info.clone()));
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
                let _ = a.api.report_status(&s, TunnelStatus::Disconnected).await;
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
