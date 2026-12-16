//! Tests de la máquina de estados con un servidor falso y un túnel simulado.
//! El tiempo de tokio está pausado, así que los timeouts de 30 s corren al instante.

use async_trait::async_trait;
use netloom_core::api::{ClientSettings, ControlPlane, ControlPlaneFactory, Delta, HeartbeatReply, MeshCandidates, Session, StatusReport, TunnelStatus};
use netloom_core::nat::{NatTraversal, RelayHandle, RelayRequest};
use netloom_core::stun::{NatType, StunReport};
use netloom_core::mesh::{LinkMode, MeshPlan};
use netloom_core::profile::AuthMethod;
use netloom_core::controller::{self, ConnState, ControllerHandle, Deps, Timing};
use netloom_core::posture::{IfaceAddr, MatchRules, Posture, ProcInfo, Probe};
use netloom_core::profile::Profile;
use netloom_core::secret::Secret;
use netloom_core::secrets::{MemoryStore, SecretKind, SecretStore};
use netloom_core::store::Store;
use netloom_core::tunnel::mock::MockBackend;
use netloom_core::{Error, ErrorKind};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const PRIV: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const SRV: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";

#[derive(Default)]
struct FakeServer {
    logins: AtomicU32,
    wrong_password: AtomicBool,
    revision: AtomicI64,
    allowed: Mutex<Vec<String>>,
    statuses: Mutex<Vec<TunnelStatus>>,
    applied: Mutex<Vec<i64>>,
    postures: Mutex<Vec<Option<String>>>,
    /// Cuántos logins más responder 409 (sesión activa).
    busy_logins: AtomicU32,
    mesh: Mutex<Option<Value>>,
    mesh_reports: Mutex<Vec<(Vec<i64>, Vec<i64>)>>,
    candidates: Mutex<Vec<(u16, Vec<String>)>>,
    /// Los candidatos completos (con `firewall` y `nat_type`).
    full_candidates: Mutex<Vec<MeshCandidates>>,
    /// Lo que devuelve `GET /settings` (por defecto, un servidor 2.0 sin versiones).
    settings: Mutex<ClientSettings>,
    /// Vencimiento de sesión: `session_expired` en config y latido.
    expired: AtomicBool,
    /// `session_expires_at` de la config (texto ISO), si hay.
    expires_at: Mutex<Option<String>>,
    /// `posture.processes` de la config; `None`: servidor viejo que no lo manda.
    processes: Mutex<Option<Vec<String>>>,
    /// `posture.processes` en la respuesta del latido.
    beat_processes: Mutex<Option<Vec<String>>>,
    /// El latido no informa el vencimiento (solo la config).
    beat_hides_expiry: AtomicBool,
    /// Posturas completas recibidas en los latidos.
    reports: Mutex<Vec<Option<Posture>>>,
    /// Vida del access token que entrega el login (segundos; 0 = una hora).
    token_ttl: AtomicI64,
    /// Respuesta de `/refresh`: 200, 401 o 404.
    refresh_code: AtomicU32,
    /// Refresh tokens recibidos.
    refreshes: Mutex<Vec<String>>,
}

impl FakeServer {
    fn config(&self) -> Value {
        let expired = self.expired.load(Ordering::SeqCst);
        // Vencida, la config llega sin rutas (como la manda el servidor).
        let allowed = if expired { vec![] } else { self.allowed.lock().unwrap().clone() };
        let mut v = json!({
            "peer": {"private_key": PRIV, "address": "100.79.0.6/32", "dns": "1.1.1.1"},
            "server": {"public_key": SRV, "endpoint": "vpn.example.com", "port": 51820},
            "interface": {"allowed_ips": allowed},
            "metadata": {"peer_id": 7},
            "revision": self.revision.load(Ordering::SeqCst),
        });
        if expired {
            v["session_expired"] = json!(true);
        }
        if let Some(at) = self.expires_at.lock().unwrap().clone() {
            v["session_expires_at"] = json!(at);
        }
        if let Some(p) = self.processes.lock().unwrap().clone() {
            v["posture"] = json!({"status": "ok", "processes": p});
        }
        v
    }
}

#[async_trait]
impl ControlPlane for FakeServer {
    async fn login(&self, _u: &str, p: &Secret, _a: AuthMethod) -> netloom_core::error::Result<Session> {
        self.logins.fetch_add(1, Ordering::SeqCst);
        if self.busy_logins.load(Ordering::SeqCst) > 0 {
            self.busy_logins.fetch_sub(1, Ordering::SeqCst);
            return Err(Error::new(ErrorKind::SessionActive, "sesión activa"));
        }
        if self.wrong_password.load(Ordering::SeqCst) || p.expose() != "correcta" {
            return Err(Error::new(ErrorKind::Auth, "Usuario o contraseña incorrectos."));
        }
        let ttl = match self.token_ttl.load(Ordering::SeqCst) {
            0 => 3600,
            t => t,
        };
        Ok(Session {
            access_token: Secret::new("tok"),
            expires_at: chrono::Utc::now() + chrono::Duration::seconds(ttl),
            peer_id: Some("7".into()),
            session_expires_at: None,
            refresh_token: Some(Secret::new("r0")),
        })
    }
    async fn refresh(&self, rt: &Secret) -> netloom_core::error::Result<Session> {
        let n = {
            let mut r = self.refreshes.lock().unwrap();
            r.push(rt.expose().to_owned());
            r.len()
        };
        match self.refresh_code.load(Ordering::SeqCst) {
            401 => Err(Error::new(ErrorKind::SessionExpired, "Tu sesión venció, volvé a iniciar sesión.")),
            404 => Err(Error::new(ErrorKind::Unsupported, "sin /refresh")),
            // Rota el refresh token; device_id puede venir null en /refresh.
            _ => Ok(Session {
                access_token: Secret::new(format!("tok{n}")),
                expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
                peer_id: None,
                session_expires_at: None,
                refresh_token: Some(Secret::new(format!("r{n}"))),
            }),
        }
    }
    async fn fetch_config(&self, _s: &Session) -> netloom_core::error::Result<Value> {
        Ok(self.config())
    }
    async fn delta(&self, _s: &Session, since: i64) -> netloom_core::error::Result<Delta> {
        let cur = self.revision.load(Ordering::SeqCst);
        Ok(Delta { has_changes: cur > since, current_revision: Some(cur), session_expired: false })
    }
    async fn report_status(&self, _s: &Session, r: &StatusReport) -> netloom_core::error::Result<HeartbeatReply> {
        self.statuses.lock().unwrap().push(r.status);
        self.postures.lock().unwrap().push(r.posture.as_ref().and_then(|p| p.hostname.clone()));
        self.reports.lock().unwrap().push(r.posture.clone());
        if let Some(rev) = r.applied_revision {
            self.applied.lock().unwrap().push(rev);
        }
        Ok(HeartbeatReply {
            session_expired: self.expired.load(Ordering::SeqCst) && !self.beat_hides_expiry.load(Ordering::SeqCst),
            processes: self.beat_processes.lock().unwrap().clone(),
        })
    }
    async fn mesh_candidates(&self, _s: &Session, c: &MeshCandidates) -> netloom_core::error::Result<()> {
        if self.mesh.lock().unwrap().is_none() {
            return Err(Error::new(ErrorKind::Unsupported, "404"));
        }
        self.candidates.lock().unwrap().push((c.listen_port, c.local_endpoints.clone()));
        self.full_candidates.lock().unwrap().push(c.clone());
        Ok(())
    }
    async fn mesh_plan(&self, _s: &Session) -> netloom_core::error::Result<MeshPlan> {
        match self.mesh.lock().unwrap().clone() {
            Some(v) => MeshPlan::from_json(&v),
            None => Err(Error::new(ErrorKind::Unsupported, "404")),
        }
    }
    async fn mesh_status(&self, _s: &Session, d: &[i64], r: &[i64]) -> netloom_core::error::Result<()> {
        self.mesh_reports.lock().unwrap().push((d.to_vec(), r.to_vec()));
        Ok(())
    }
    async fn disconnect(&self, _s: &Session) -> netloom_core::error::Result<()> {
        Ok(())
    }
    async fn client_settings(&self) -> netloom_core::error::Result<ClientSettings> {
        Ok(self.settings.lock().unwrap().clone())
    }
}

struct Factory(Arc<FakeServer>);
impl ControlPlaneFactory for Factory {
    fn for_profile(&self, _p: &Profile) -> netloom_core::error::Result<Arc<dyn ControlPlane>> {
        Ok(self.0.clone())
    }
}

/// STUN y relay simulados: el relay "abre" un proxy en 127.0.0.1:40000.
#[derive(Default)]
struct FakeNat {
    stun: Mutex<StunReport>,
    /// Puerto local de cada consulta STUN (`Some`: el de WireGuard, antes del túnel).
    stun_calls: Mutex<Vec<Option<u16>>>,
    relays: Mutex<Vec<RelayRequest>>,
    relay_fails: AtomicBool,
    resolves: AtomicU32,
}

#[async_trait]
impl NatTraversal for FakeNat {
    /// El nombre del hub "resuelve" a 203.0.113.1 (y se cuenta: tiene que ser antes del túnel).
    async fn resolve(&self, _host: &str, port: u16) -> netloom_core::error::Result<Vec<std::net::SocketAddr>> {
        self.resolves.fetch_add(1, Ordering::SeqCst);
        Ok(vec![std::net::SocketAddr::new("203.0.113.1".parse().unwrap(), port)])
    }
    async fn stun(&self, _host: &str, _port: u16, local_port: Option<u16>) -> StunReport {
        self.stun_calls.lock().unwrap().push(local_port);
        *self.stun.lock().unwrap()
    }
    async fn start_relay(&self, req: RelayRequest, _token: tokio::sync::watch::Receiver<Secret>) -> netloom_core::error::Result<RelayHandle> {
        if self.relay_fails.load(Ordering::SeqCst) {
            return Err(Error::new(ErrorKind::Network, "sin relay"));
        }
        let remote_ips = req.addrs.iter().map(|a| a.ip()).collect();
        let wg_port = req.wg_port;
        self.relays.lock().unwrap().push(req);
        Ok(RelayHandle { local: "127.0.0.1:40000".parse().unwrap(), wg_port, remote_ips, guard: Box::new(()) })
    }
}

struct Harness {
    handle: ControllerHandle,
    server: Arc<FakeServer>,
    nat: Arc<FakeNat>,
    backend: Arc<MockBackend>,
    secrets: Arc<MemoryStore>,
    store: Arc<Mutex<Store>>,
    _dir: tempfile::TempDir,
}

/// Un equipo Linux con Wi-Fi, Docker, loopback, link-local y el túnel levantado.
fn fake_probe() -> Probe {
    let a = |name: &str, ip: &str, prefix: u8| IfaceAddr { name: name.into(), ip: ip.parse().unwrap(), prefix };
    let ifaces = vec![
        a("lo", "127.0.0.1", 8),
        a("wlan0", "192.168.70.20", 24),
        a("wlan0", "fe80::1", 64),
        a("docker0", "172.17.0.1", 16),
        a("netloom0", "100.79.0.6", 32),
    ];
    Probe {
        interfaces: Arc::new(move || ifaces.clone()),
        processes: Arc::new(|| Some(vec![ProcInfo { names: vec!["falcon-sensor".into()], path: Some("/opt/CrowdStrike/falcon-sensor".into()) }])),
        rules: MatchRules::for_os("linux"),
    }
}

fn harness(password: &str) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    let profile = store.upsert(Profile::new("Oficina", "vpn.example.com", "ana")).unwrap();
    let store = Arc::new(Mutex::new(store));
    let secrets = Arc::new(MemoryStore::default());
    secrets.set(profile.id, SecretKind::Password, &Secret::new(password)).unwrap();
    let server = Arc::new(FakeServer::default());
    *server.allowed.lock().unwrap() = vec!["100.79.0.0/16".into(), "192.168.70.0/24".into()];
    let backend = Arc::new(MockBackend::default());
    let nat = Arc::new(FakeNat::default());
    let handle = controller::spawn(Deps {
        store: store.clone(),
        secrets: secrets.clone(),
        api: Arc::new(Factory(server.clone())),
        backend: backend.clone(),
        local_ips: Arc::new(|| vec!["192.168.70.20".parse().unwrap()]),
        timing: Timing::default(),
        posture: tokio::sync::watch::channel(Some(netloom_core::posture::linux_from("6.8.0", "ana-nb", None))).1,
        probe: fake_probe(),
        nat: nat.clone(),
    });
    Harness { handle, server, nat, backend, secrets, store, _dir: dir }
}

async fn wait_for(h: &ControllerHandle, pred: impl Fn(&ConnState) -> bool, max: Duration) -> ConnState {
    let mut rx = h.subscribe();
    let fut = async {
        loop {
            {
                let s = rx.borrow_and_update().clone();
                if pred(&s) {
                    return s;
                }
            }
            rx.changed().await.unwrap();
        }
    };
    tokio::time::timeout(max, fut).await.unwrap_or_else(|_| panic!("timeout; estado actual: {:?}", h.current()))
}

fn connected(s: &ConnState) -> bool {
    matches!(s, ConnState::Connected(_))
}

#[tokio::test(start_paused = true)]
async fn connects_and_excludes_local_lan() {
    let h = harness("correcta");
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.routes, vec!["100.79.0.0/16"]);
    assert_eq!(info.tunnel_ip.unwrap().to_string(), "100.79.0.6");
    assert!(h.backend.is_up());
    let conf = h.backend.conf().unwrap();
    assert!(conf.contains("AllowedIPs = 100.79.0.0/16\n"));
    assert!(conf.contains("ListenPort = 51821"), "puerto fijo para el mesh");
    tokio::time::sleep(Duration::from_millis(10)).await;
    assert_eq!(h.server.statuses.lock().unwrap().as_slice(), &[TunnelStatus::Connected]);
    // Confirma la revisión aplicada (NetLoom 2.0 muestra el equipo como sincronizado).
    assert_eq!(h.server.applied.lock().unwrap().as_slice(), &[0]);
}

#[tokio::test(start_paused = true)]
async fn heartbeat_every_10_seconds_with_applied_revision() {
    let h = harness("correcta");
    h.server.revision.store(4, Ordering::SeqCst);
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(35)).await;
    let applied = h.server.applied.lock().unwrap().clone();
    assert!(applied.len() >= 4, "latidos: {applied:?}");
    assert!(applied.iter().all(|r| *r == 4));
}

#[tokio::test(start_paused = true)]
async fn heartbeat_carries_the_device_posture() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    let postures = h.server.postures.lock().unwrap().clone();
    assert!(!postures.is_empty() && postures.iter().all(|p| p.as_deref() == Some("ana-nb")), "{postures:?}");
}

#[tokio::test(start_paused = true)]
async fn retries_login_while_server_sees_previous_session() {
    let h = harness("correcta");
    h.server.busy_logins.store(2, Ordering::SeqCst);
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(120)).await;
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 3);
}

#[tokio::test(start_paused = true)]
async fn gives_up_when_another_device_keeps_the_session() {
    let h = harness("correcta");
    h.server.busy_logins.store(100, Ordering::SeqCst);
    h.handle.connect();
    let s = wait_for(&h.handle, |s| matches!(s, ConnState::Failed { .. }), Duration::from_secs(300)).await;
    assert!(matches!(s, ConnState::Failed { kind: ErrorKind::SessionActive, .. }));
    assert!(!h.backend.is_up());
}

const MESH_A: &str = "hJ4c8k1oQ0Q6cO2YbU6m2pM9dF4rS0aX3wZ7eT1yV5g=";
const MESH_B: &str = "Vq2bS6m0sAMRPq1o3PiI0dUHqZlOYn2cDy9bG6Lh0ks=";

#[tokio::test(start_paused = true)]
async fn mesh_goes_direct_with_reachable_peer() {
    let h = harness("correcta");
    *h.server.mesh.lock().unwrap() = Some(json!({"enabled": true, "peers": [
        {"peer_id": 11, "name": "ana", "public_key": MESH_A, "tunnel_ip": "100.79.0.11", "endpoints": ["190.2.10.4:51821"]},
        {"peer_id": 12, "name": "bruno", "public_key": MESH_B, "tunnel_ip": "100.79.0.12", "endpoints": ["181.30.5.9:40112"]}
    ]}));
    h.backend.mesh_reachable.lock().unwrap().push(MESH_A.into());
    h.handle.connect();
    let s = wait_for(
        &h.handle,
        |s| matches!(s, ConnState::Connected(i) if i.mesh.links.iter().any(|l| l.mode == LinkMode::Direct)),
        Duration::from_secs(60),
    )
    .await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.mesh.server_enabled, Some(true));
    let a = info.mesh.links.iter().find(|l| l.peer_id == 11).unwrap();
    assert_eq!(a.mode, LinkMode::Direct);
    let b = info.mesh.links.iter().find(|l| l.peer_id == 12).unwrap();
    assert_eq!(b.mode, LinkMode::Trying);
    let peers = h.backend.mesh_peers();
    assert_eq!(peers[MESH_A], ("190.2.10.4:51821".to_string(), true), "con ruta /32: tráfico directo");
    assert!(!peers[MESH_B].1, "sin ruta: el tráfico sigue por el hub");
    // Candidatos: la IP de la LAN con el puerto fijo.
    assert_eq!(h.server.candidates.lock().unwrap()[0], (51821, vec!["192.168.70.20:51821".to_string()]));
    assert!(h.server.mesh_reports.lock().unwrap().iter().any(|(d, _)| d == &vec![11]));

    // El servidor deja de autorizar a "ana": se quita el peer directo.
    *h.server.mesh.lock().unwrap() = Some(json!({"enabled": false}));
    wait_for(&h.handle, |s| matches!(s, ConnState::Connected(i) if i.mesh.links.is_empty()), Duration::from_secs(30)).await;
    assert!(h.backend.mesh_peers().is_empty());
}

#[tokio::test(start_paused = true)]
async fn old_server_without_mesh_is_not_asked_again() {
    let h = harness("correcta");
    h.handle.connect();
    let s = wait_for(&h.handle, |s| matches!(s, ConnState::Connected(i) if i.mesh.server_enabled == Some(false)), Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert!(info.notes.iter().any(|n| n.contains("no tiene mesh")));
    tokio::time::sleep(Duration::from_secs(60)).await;
    assert!(h.server.candidates.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn wrong_password_fails_without_tunnel() {
    let h = harness("incorrecta");
    h.handle.connect();
    let s = wait_for(&h.handle, |s| matches!(s, ConnState::Failed { .. }), Duration::from_secs(60)).await;
    assert!(matches!(s, ConnState::Failed { kind: ErrorKind::Auth, .. }));
    assert!(!h.backend.is_up());
}

#[tokio::test(start_paused = true)]
async fn no_handshake_reports_public_key_and_tears_down() {
    let h = harness("correcta");
    h.backend.never_handshake();
    h.handle.connect();
    let s = wait_for(&h.handle, |s| matches!(s, ConnState::Failed { .. }), Duration::from_secs(120)).await;
    match s {
        ConnState::Failed { kind, client_public_key, .. } => {
            assert_eq!(kind, ErrorKind::NoHandshake);
            assert_eq!(client_public_key.unwrap().len(), 44);
        }
        _ => unreachable!(),
    }
    assert!(!h.backend.is_up());
}

#[tokio::test(start_paused = true)]
async fn cancel_while_waiting_for_handshake() {
    let h = harness("correcta");
    h.backend.never_handshake();
    h.handle.connect();
    wait_for(
        &h.handle,
        |s| matches!(s, ConnState::Connecting { step: netloom_core::controller::ConnectStep::WaitingHandshake, .. }),
        Duration::from_secs(10),
    )
    .await;
    h.handle.disconnect();
    wait_for(&h.handle, |s| matches!(s, ConnState::Disconnected), Duration::from_secs(10)).await;
    assert!(!h.backend.is_up());
}

#[tokio::test(start_paused = true)]
async fn reuses_token_instead_of_logging_in_every_minute() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    // 10 minutos de sync periódico sin cambios.
    tokio::time::sleep(Duration::from_secs(600)).await;
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1);
    // La sesión quedó en el almacén seguro, no en disco.
    assert!(h.secrets.get(h.store.lock().unwrap().active().unwrap().id, SecretKind::Session).unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn applies_server_changes_from_delta() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    assert_eq!(h.backend.up_calls(), 1);
    *h.server.allowed.lock().unwrap() = vec!["100.79.0.0/16".into(), "10.50.0.0/16".into()];
    h.server.revision.store(2, Ordering::SeqCst);
    let s = wait_for(
        &h.handle,
        |s| matches!(s, ConnState::Connected(i) if i.routes.len() == 2),
        Duration::from_secs(120),
    )
    .await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert!(info.routes.contains(&"10.50.0.0/16".to_string()));
    assert_eq!(h.backend.up_calls(), 2);
}

#[tokio::test(start_paused = true)]
async fn reconnects_when_link_drops() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    h.backend.drop_link();
    wait_for(&h.handle, |s| matches!(s, ConnState::Reconnecting { .. }), Duration::from_secs(60)).await;
    h.backend.restore_link();
    wait_for(&h.handle, connected, Duration::from_secs(120)).await;
    assert!(h.backend.up_calls() >= 2);
}

#[tokio::test(start_paused = true)]
async fn shutdown_tears_down_tunnel() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    h.handle.shutdown(Duration::from_secs(30)).await;
    assert!(!h.backend.is_up());
    assert!(h.server.statuses.lock().unwrap().contains(&TunnelStatus::Disconnected));
}

#[tokio::test(start_paused = true)]
async fn shows_server_version_and_asks_to_update_when_too_old() {
    let h = harness("correcta");
    *h.server.settings.lock().unwrap() =
        ClientSettings { server_version: Some("9.0.0".into()), min_client_version: Some("9.0.0".into()), ..Default::default() };
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.server_version.as_deref(), Some("9.0.0"));
    assert_eq!(info.update_required.as_deref(), Some("9.0.0"), "conecta igual, pero avisa");
    assert!(info.notes.iter().any(|n| n.contains("Actualizá")));
}

#[tokio::test(start_paused = true)]
async fn no_update_notice_when_the_client_is_new_enough() {
    let h = harness("correcta");
    *h.server.settings.lock().unwrap() =
        ClientSettings { server_version: Some("2.1.0".into()), min_client_version: Some("2.0.0".into()), ..Default::default() };
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.server_version.as_deref(), Some("2.1.0"));
    assert_eq!(info.update_required, None);
}

fn failed_kind(s: &ConnState) -> Option<ErrorKind> {
    match s {
        ConnState::Failed { kind, .. } => Some(*kind),
        _ => None,
    }
}

#[tokio::test(start_paused = true)]
async fn expired_session_in_heartbeat_tears_down_and_waits_for_the_person() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    let pid = h.store.lock().unwrap().active().unwrap().id;
    h.server.expired.store(true, Ordering::SeqCst);
    let s = wait_for(&h.handle, |s| failed_kind(s).is_some(), Duration::from_secs(30)).await;
    let ConnState::Failed { kind, message, .. } = s else { unreachable!() };
    assert_eq!(kind, ErrorKind::SessionExpired);
    assert_eq!(message, "Tu sesión venció, volvé a iniciar sesión.");
    assert!(!h.backend.is_up(), "túnel abajo");
    // Sesión y contraseña borradas: no hay login silencioso.
    assert!(h.secrets.get(pid, SecretKind::Session).unwrap().is_none());
    assert!(h.secrets.get(pid, SecretKind::Password).unwrap().is_none());
    // Sin bucle: no reintenta solo, aunque tenga reconexión automática.
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1);
    assert_eq!(failed_kind(&h.handle.current()), Some(ErrorKind::SessionExpired));
    // La persona escribe la contraseña de nuevo: conecta.
    h.server.expired.store(false, Ordering::SeqCst);
    h.secrets.set(pid, SecretKind::Password, &Secret::new("correcta")).unwrap();
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 2);
}

#[tokio::test(start_paused = true)]
async fn expired_config_at_connect_does_not_bring_the_tunnel_up() {
    let h = harness("correcta");
    h.server.expired.store(true, Ordering::SeqCst);
    h.handle.connect();
    let s = wait_for(&h.handle, |s| failed_kind(s).is_some(), Duration::from_secs(60)).await;
    assert_eq!(failed_kind(&s), Some(ErrorKind::SessionExpired));
    assert_eq!(h.backend.up_calls(), 0);
    let pid = h.store.lock().unwrap().active().unwrap().id;
    assert!(h.secrets.get(pid, SecretKind::Password).unwrap().is_none());
    // Conectar de nuevo sin contraseña: pide la contraseña, no entra solo.
    h.handle.connect();
    let s = wait_for(&h.handle, |s| failed_kind(s) == Some(ErrorKind::Profile), Duration::from_secs(60)).await;
    assert!(matches!(s, ConnState::Failed { .. }));
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn expired_session_found_by_the_periodic_sync() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    // El vencimiento da una revisión nueva; la config llega vencida (el latido no lo dice,
    // como un servidor que solo lo informa en la config).
    h.server.beat_hides_expiry.store(true, Ordering::SeqCst);
    h.server.revision.store(2, Ordering::SeqCst);
    h.server.expired.store(true, Ordering::SeqCst);
    let s = wait_for(&h.handle, |s| failed_kind(s).is_some(), Duration::from_secs(120)).await;
    assert_eq!(failed_kind(&s), Some(ErrorKind::SessionExpired));
    assert!(!h.backend.is_up());
}

#[tokio::test(start_paused = true)]
async fn shows_when_the_device_session_expires() {
    let h = harness("correcta");
    *h.server.expires_at.lock().unwrap() = Some("2027-01-10T12:00:00Z".into());
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.session_expires_at.unwrap().to_rfc3339(), "2027-01-10T12:00:00+00:00");
    let v = serde_json::to_value(&*info).unwrap();
    assert_eq!(v["session_expires_at"], json!("2027-01-10T12:00:00Z"));
}

#[tokio::test(start_paused = true)]
async fn heartbeat_reports_local_networks_and_the_processes_asked_for() {
    let h = harness("correcta");
    *h.server.processes.lock().unwrap() = Some(vec!["falcon-sensor".into(), "/opt/edr/agent".into()]);
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_millis(10)).await;
    let p = h.server.reports.lock().unwrap().last().cloned().flatten().unwrap();
    // Sin loopback, link-local ni el túnel; llevadas a red.
    assert_eq!(p.local_networks.unwrap(), vec!["172.17.0.0/16".to_string(), "192.168.70.0/24".to_string()]);
    let procs = p.processes.unwrap();
    assert_eq!(procs.len(), 2);
    assert!(procs["falcon-sensor"]);
    assert!(!procs["/opt/edr/agent"]);

    // El latido trae una lista nueva: se usa la última.
    *h.server.beat_processes.lock().unwrap() = Some(vec!["/opt/CrowdStrike/falcon-sensor".into()]);
    tokio::time::sleep(Duration::from_secs(21)).await;
    let p = h.server.reports.lock().unwrap().last().cloned().flatten().unwrap();
    let procs = p.processes.unwrap();
    assert_eq!(procs.keys().collect::<Vec<_>>(), vec!["/opt/CrowdStrike/falcon-sensor"]);
    assert!(procs["/opt/CrowdStrike/falcon-sensor"]);
}

#[tokio::test(start_paused = true)]
async fn old_server_gets_networks_but_no_processes() {
    let h = harness("correcta");
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    let reports = h.server.reports.lock().unwrap().clone();
    assert!(!reports.is_empty());
    for p in reports.into_iter().flatten() {
        assert!(p.local_networks.is_some());
        assert_eq!(p.processes, None, "nada pedido: no se manda");
        assert!(serde_json::to_value(&p).unwrap().get("processes").is_none());
    }
}

// ── NAT traversal: STUN, relay TLS y firewall local del mesh ──

fn nat_server(h: &Harness, relay: bool) {
    *h.server.settings.lock().unwrap() = ClientSettings {
        stun_port: Some(3478),
        relay_port: relay.then_some(7773),
        relay_peer: true,
        ..Default::default()
    };
    *h.server.mesh.lock().unwrap() = Some(json!({"enabled": true, "peers": []}));
}

fn via_relay(s: &ConnState) -> bool {
    matches!(s, ConnState::Connected(i) if i.via_relay)
}

#[tokio::test(start_paused = true)]
async fn blocked_udp_connects_through_the_relay_and_returns_to_udp() {
    let h = harness("correcta");
    nat_server(&h, true);
    *h.backend.udp_blocked.lock().unwrap() = true;
    *h.nat.stun.lock().unwrap() = StunReport { nat: NatType::Blocked, mapped: None, reachable: false };
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(120)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert!(info.via_relay, "Conectado por relay");
    let conf = h.backend.conf().unwrap();
    assert!(conf.contains("Endpoint = 127.0.0.1:40000\n"), "{conf}");
    let relays = h.nat.relays.lock().unwrap().clone();
    assert_eq!(relays.len(), 1);
    assert_eq!((relays[0].host.as_str(), relays[0].peer_id), ("vpn.example.com", Some(7)));
    // Resuelto antes del túnel, una sola vez; el proxy se conecta a esa IP y es la que sale de
    // los AllowedIPs. El túnel escucha en un puerto fijo: el único que acepta el proxy.
    assert_eq!(relays[0].addrs, ["203.0.113.1:7773".parse().unwrap()]);
    assert_eq!(h.nat.resolves.load(Ordering::SeqCst), 1);
    assert!(relays[0].wg_port > 0);
    assert!(conf.contains(&format!("ListenPort = {}\n", relays[0].wg_port)), "{conf}");
    // Por el relay no hay UDP: el servidor no ofrece enlaces directos.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(h.server.full_candidates.lock().unwrap().last().unwrap().nat_type, NatType::Blocked);

    // La red vuelve a dejar pasar UDP: en la próxima prueba (5 min) vuelve al hub por UDP.
    *h.backend.udp_blocked.lock().unwrap() = false;
    *h.nat.stun.lock().unwrap() = StunReport { nat: NatType::Cone, mapped: None, reachable: true };
    tokio::time::sleep(Duration::from_secs(300)).await;
    wait_for(&h.handle, |s| connected(s) && !via_relay(s), Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert!(!via_relay(&h.handle.current()));
    assert!(h.backend.conf().unwrap().contains("Endpoint = vpn.example.com:51820\n"));
    assert!(h.nat.stun_calls.lock().unwrap().contains(&None), "la prueba de UDP sale de un puerto efímero");
    assert_eq!(h.nat.relays.lock().unwrap().len(), 1);
}

#[tokio::test(start_paused = true)]
async fn failed_return_to_udp_goes_back_to_the_relay() {
    let h = harness("correcta");
    nat_server(&h, true);
    *h.backend.udp_blocked.lock().unwrap() = true;
    h.handle.connect();
    wait_for(&h.handle, via_relay, Duration::from_secs(120)).await;
    // STUN contesta pero el puerto de WireGuard sigue bloqueado.
    *h.nat.stun.lock().unwrap() = StunReport { nat: NatType::Cone, mapped: None, reachable: true };
    tokio::time::sleep(Duration::from_secs(300)).await;
    wait_for(&h.handle, |s| connected(s) && !via_relay(s), Duration::from_secs(60)).await;
    wait_for(&h.handle, via_relay, Duration::from_secs(60)).await;
    assert!(h.backend.conf().unwrap().contains("Endpoint = 127.0.0.1:40000\n"));
    // Sigue conectado (no reconectó de cero) y el mismo relay se reusa.
    assert_eq!(h.nat.relays.lock().unwrap().len(), 1);
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn without_relay_on_the_server_blocked_udp_fails_as_before() {
    let h = harness("correcta");
    nat_server(&h, false);
    *h.backend.udp_blocked.lock().unwrap() = true;
    h.handle.connect();
    let s = wait_for(&h.handle, |s| matches!(s, ConnState::Failed { .. }), Duration::from_secs(120)).await;
    assert!(matches!(s, ConnState::Failed { kind: ErrorKind::NoHandshake, .. }));
    assert!(h.nat.relays.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn relay_that_cannot_open_keeps_waiting_for_udp() {
    let h = harness("correcta");
    nat_server(&h, true);
    h.nat.relay_fails.store(true, Ordering::SeqCst);
    // UDP tarda (handshake a los 15 s): el relay falla y la conexión sigue esperando UDP.
    *h.backend.handshake_after.lock().unwrap() = Some(Duration::from_secs(15));
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(120)).await;
    assert!(!via_relay(&s));
    assert!(h.backend.conf().unwrap().contains("Endpoint = vpn.example.com:51820\n"));
}

#[tokio::test(start_paused = true)]
async fn stun_result_goes_in_the_mesh_candidates() {
    let h = harness("correcta");
    nat_server(&h, true);
    let public: std::net::SocketAddr = "203.0.113.7:51821".parse().unwrap();
    *h.nat.stun.lock().unwrap() = StunReport { nat: NatType::Cone, mapped: Some(public), reachable: true };
    h.handle.connect();
    let s = wait_for(&h.handle, |s| matches!(s, ConnState::Connected(i) if i.mesh.server_enabled == Some(true)), Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.mesh.nat_type, Some(NatType::Cone));
    assert!(info.mesh.firewall);
    // Antes del túnel, desde el puerto de WireGuard.
    assert_eq!(h.nat.stun_calls.lock().unwrap()[0], Some(51821));
    let c = h.server.full_candidates.lock().unwrap()[0].clone();
    assert_eq!(c.local_endpoints, vec!["192.168.70.20:51821".to_string(), "203.0.113.7:51821".to_string()]);
    assert_eq!(c.nat_type, NatType::Cone);
    assert!(c.firewall);
    // Cada 5 min se mide de nuevo (desde un puerto efímero) y se informa el cambio.
    *h.nat.stun.lock().unwrap() = StunReport { nat: NatType::Symmetric, mapped: None, reachable: true };
    tokio::time::sleep(Duration::from_secs(310)).await;
    let c = h.server.full_candidates.lock().unwrap().last().unwrap().clone();
    assert_eq!(c.nat_type, NatType::Symmetric);
    assert_eq!(c.local_endpoints, vec!["192.168.70.20:51821".to_string()], "sin NAT cono el srflx no sirve");
    assert_eq!(h.nat.stun_calls.lock().unwrap()[1], None);
}

#[tokio::test(start_paused = true)]
async fn stun_port_filtered_but_udp_tunnel_up_is_not_reported_blocked() {
    let h = harness("correcta");
    nat_server(&h, true);
    *h.nat.stun.lock().unwrap() = StunReport { nat: NatType::Blocked, mapped: None, reachable: false };
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    assert!(!via_relay(&s));
    tokio::time::sleep(Duration::from_secs(1)).await;
    // El túnel anda por UDP: decir «blocked» dejaría al equipo sin ningún enlace directo.
    assert_eq!(h.server.full_candidates.lock().unwrap()[0].nat_type, NatType::Unknown);
}

#[tokio::test(start_paused = true)]
async fn old_server_without_stun_keeps_todays_candidates() {
    let h = harness("correcta");
    *h.server.mesh.lock().unwrap() = Some(json!({"enabled": true, "peers": []}));
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert!(h.nat.stun_calls.lock().unwrap().is_empty());
    assert!(h.nat.relays.lock().unwrap().is_empty());
    let c = h.server.full_candidates.lock().unwrap()[0].clone();
    assert_eq!(c.nat_type, NatType::Unknown);
    assert_eq!(c.local_endpoints, vec!["192.168.70.20:51821".to_string()]);
}

fn restricted_plan(h: &Harness) {
    *h.server.mesh.lock().unwrap() = Some(json!({"enabled": true, "peers": [
        {"peer_id": 11, "name": "ana", "public_key": MESH_A, "tunnel_ip": "100.79.0.11", "endpoints": ["190.2.10.4:51821"],
         "inbound": {"all": true, "rules": []}},
        {"peer_id": 12, "name": "bruno", "public_key": MESH_B, "tunnel_ip": "100.79.0.12", "endpoints": ["181.30.5.9:40112"],
         "inbound": {"all": false, "rules": [{"protocol": "tcp", "port_start": 22, "port_end": 22}]}}
    ]}));
}

#[tokio::test(start_paused = true)]
async fn restricted_peers_go_direct_with_the_local_firewall() {
    use netloom_core::firewall::{Access, PortRange, Proto};
    let h = harness("correcta");
    restricted_plan(&h);
    h.backend.mesh_reachable.lock().unwrap().extend([MESH_A.to_string(), MESH_B.to_string()]);
    h.handle.connect();
    wait_for(
        &h.handle,
        |s| matches!(s, ConnState::Connected(i) if i.mesh.links.iter().filter(|l| l.mode == LinkMode::Direct).count() == 2),
        Duration::from_secs(60),
    )
    .await;
    assert!(h.server.full_candidates.lock().unwrap().iter().all(|c| c.firewall));
    let rules = h.backend.inbound().unwrap();
    assert_eq!(rules.len(), 2);
    assert_eq!(rules[0].access, Access::All);
    assert_eq!(rules[1].access, Access::Ports(vec![PortRange { protocol: Proto::Tcp, port_start: 22, port_end: 22 }]));
    // Las reglas se aplican una vez (y la prueba inicial), no en cada latido.
    let calls = *h.backend.inbound_calls.lock().unwrap();
    tokio::time::sleep(Duration::from_secs(30)).await;
    assert_eq!(*h.backend.inbound_calls.lock().unwrap(), calls);
    // Al desconectar, las reglas se van con el túnel.
    h.handle.disconnect();
    wait_for(&h.handle, |s| matches!(s, ConnState::Disconnected), Duration::from_secs(30)).await;
    assert!(h.backend.inbound().is_none());
}

#[tokio::test(start_paused = true)]
async fn without_local_firewall_restricted_peers_stay_on_the_hub() {
    let h = harness("correcta");
    restricted_plan(&h);
    *h.backend.fail_inbound.lock().unwrap() = true;
    h.backend.mesh_reachable.lock().unwrap().extend([MESH_A.to_string(), MESH_B.to_string()]);
    h.handle.connect();
    let s = wait_for(
        &h.handle,
        |s| matches!(s, ConnState::Connected(i) if i.mesh.links.iter().any(|l| l.mode == LinkMode::Direct)),
        Duration::from_secs(60),
    )
    .await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert!(!info.mesh.firewall);
    assert_eq!(info.mesh.links.iter().map(|l| l.peer_id).collect::<Vec<_>>(), vec![11]);
    assert!(!h.backend.mesh_peers().contains_key(MESH_B), "nunca se arma un enlace sin su filtro");
    assert!(h.server.full_candidates.lock().unwrap().iter().all(|c| !c.firewall));
}

fn two_direct(s: &ConnState) -> bool {
    matches!(s, ConnState::Connected(i) if i.mesh.links.iter().filter(|l| l.mode == LinkMode::Direct).count() == 2)
}

fn pos(ops: &[String], what: &str) -> usize {
    ops.iter().position(|o| o == what).unwrap_or_else(|| panic!("falta «{what}» en {ops:?}"))
}

#[tokio::test(start_paused = true)]
async fn rules_go_in_before_links_and_links_leave_before_rules_shrink() {
    let h = harness("correcta");
    restricted_plan(&h);
    h.backend.mesh_reachable.lock().unwrap().extend([MESH_A.to_string(), MESH_B.to_string()]);
    h.handle.connect();
    wait_for(&h.handle, two_direct, Duration::from_secs(60)).await;
    let ops = h.backend.ops();
    // El filtro de bruno está antes que su enlace.
    assert!(pos(&ops, "rules [100.79.0.11,100.79.0.12]") < pos(&ops, &format!("probe {MESH_B}")), "{ops:?}");
    // Bruno sale del plan: primero se va su enlace, después se achican las reglas.
    let start = ops.len();
    *h.server.mesh.lock().unwrap() = Some(json!({"enabled": true, "peers": [
        {"peer_id": 11, "name": "ana", "public_key": MESH_A, "tunnel_ip": "100.79.0.11", "endpoints": ["190.2.10.4:51821"],
         "inbound": {"all": true, "rules": []}}
    ]}));
    wait_for(&h.handle, |s| matches!(s, ConnState::Connected(i) if i.mesh.links.len() == 1), Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let ops = h.backend.ops()[start..].to_vec();
    assert!(pos(&ops, &format!("remove {MESH_B}")) < pos(&ops, "rules [100.79.0.11]"), "{ops:?}");
}

#[tokio::test(start_paused = true)]
async fn firewall_rules_removed_from_outside_are_put_back() {
    let h = harness("correcta");
    restricted_plan(&h);
    h.backend.mesh_reachable.lock().unwrap().extend([MESH_A.to_string(), MESH_B.to_string()]);
    h.handle.connect();
    wait_for(&h.handle, two_direct, Duration::from_secs(60)).await;
    // Alguien hace `nft flush ruleset`: en la próxima ronda se reponen las mismas reglas.
    h.backend.clear_inbound_externally();
    tokio::time::sleep(Duration::from_secs(120)).await;
    assert_eq!(h.backend.inbound().map(|r| r.len()), Some(2));
    let ConnState::Connected(info) = h.handle.current() else { panic!("desconectado") };
    assert!(info.mesh.firewall);
    assert!(two_direct(&h.handle.current()));
}

#[tokio::test(start_paused = true)]
async fn firewall_that_cannot_be_put_back_drops_the_restricted_links() {
    let h = harness("correcta");
    restricted_plan(&h);
    h.backend.mesh_reachable.lock().unwrap().extend([MESH_A.to_string(), MESH_B.to_string()]);
    h.handle.connect();
    wait_for(&h.handle, two_direct, Duration::from_secs(60)).await;
    h.backend.clear_inbound_externally();
    *h.backend.fail_reapply.lock().unwrap() = true;
    wait_for(&h.handle, |s| matches!(s, ConnState::Connected(i) if !i.mesh.firewall), Duration::from_secs(120)).await;
    tokio::time::sleep(Duration::from_secs(120)).await;
    // Sin filtro, bruno (acceso parcial) vuelve al hub y el equipo deja de decir que filtra.
    assert!(!h.backend.mesh_peers().contains_key(MESH_B), "un enlace con acceso parcial sin su filtro");
    assert!(!h.server.full_candidates.lock().unwrap().last().unwrap().firewall);
    let ConnState::Connected(info) = h.handle.current() else { panic!("desconectado") };
    assert_eq!(info.mesh.links.iter().map(|l| l.peer_id).collect::<Vec<_>>(), vec![11]);
}

// ── Renovación del token: /refresh, nunca la contraseña ──

fn stale_token_harness(code: u32) -> Harness {
    let h = harness("correcta");
    // El login entrega un token ya "vencido" (menos del minuto de margen): el próximo latido renueva.
    h.server.token_ttl.store(30, Ordering::SeqCst);
    h.server.refresh_code.store(code, Ordering::SeqCst);
    h
}

#[tokio::test(start_paused = true)]
async fn stale_token_is_refreshed_instead_of_logging_in() {
    let h = stale_token_harness(200);
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(25)).await;
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1, "sin login con la contraseña guardada");
    let refreshes = h.server.refreshes.lock().unwrap().clone();
    assert_eq!(refreshes.first().map(String::as_str), Some("r0"));
    // El token renovado dura una hora: no se vuelve a renovar en cada latido.
    assert_eq!(refreshes.len(), 1, "{refreshes:?}");
    // La sesión guardada tiene el refresh token rotado y conserva el id del equipo.
    let pid = h.store.lock().unwrap().active().unwrap().id;
    let raw = h.secrets.get(pid, SecretKind::Session).unwrap().unwrap();
    let saved: Session = serde_json::from_str(raw.expose()).unwrap();
    assert_eq!(saved.refresh_token.as_ref().map(|t| t.expose()), Some("r1"));
    assert_eq!(saved.peer_id.as_deref(), Some("7"));
    assert!(connected(&h.handle.current()));
}

#[tokio::test(start_paused = true)]
async fn refresh_rejected_means_sign_in_again_without_using_the_password() {
    let h = stale_token_harness(401);
    h.handle.connect();
    let s = wait_for(&h.handle, |s| failed_kind(s).is_some(), Duration::from_secs(60)).await;
    assert_eq!(failed_kind(&s), Some(ErrorKind::SessionExpired));
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1, "nunca vuelve a la contraseña");
    assert!(!h.backend.is_up());
    let pid = h.store.lock().unwrap().active().unwrap().id;
    assert!(h.secrets.get(pid, SecretKind::Password).unwrap().is_none());
    assert!(h.secrets.get(pid, SecretKind::Session).unwrap().is_none());
    tokio::time::sleep(Duration::from_secs(300)).await;
    assert_eq!(h.server.logins.load(Ordering::SeqCst), 1);
}

#[tokio::test(start_paused = true)]
async fn server_without_refresh_falls_back_to_the_password() {
    let h = stale_token_harness(404);
    h.handle.connect();
    wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert!(!h.server.refreshes.lock().unwrap().is_empty());
    assert!(h.server.logins.load(Ordering::SeqCst) >= 2, "servidor 2.0: login con contraseña");
    assert!(connected(&h.handle.current()));
}
