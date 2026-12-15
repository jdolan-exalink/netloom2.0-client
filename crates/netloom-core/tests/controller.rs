//! Tests de la máquina de estados con un servidor falso y un túnel simulado.
//! El tiempo de tokio está pausado, así que los timeouts de 30 s corren al instante.

use async_trait::async_trait;
use netloom_core::api::{ClientSettings, ControlPlane, ControlPlaneFactory, Delta, Session, StatusReport, TunnelStatus};
use netloom_core::mesh::{LinkMode, MeshPlan};
use netloom_core::profile::AuthMethod;
use netloom_core::controller::{self, ConnState, ControllerHandle, Deps, Timing};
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
    /// Lo que devuelve `GET /settings` (por defecto, un servidor 2.0 sin versiones).
    settings: Mutex<ClientSettings>,
}

impl FakeServer {
    fn config(&self) -> Value {
        json!({
            "peer": {"private_key": PRIV, "address": "100.79.0.6/32", "dns": "1.1.1.1"},
            "server": {"public_key": SRV, "endpoint": "vpn.example.com", "port": 51820},
            "interface": {"allowed_ips": self.allowed.lock().unwrap().clone()},
            "metadata": {"peer_id": 7},
            "revision": self.revision.load(Ordering::SeqCst),
        })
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
        Ok(Session {
            access_token: Secret::new("tok"),
            expires_at: chrono::Utc::now() + chrono::Duration::hours(1),
            peer_id: Some("7".into()),
        })
    }
    async fn fetch_config(&self, _s: &Session) -> netloom_core::error::Result<Value> {
        Ok(self.config())
    }
    async fn delta(&self, _s: &Session, since: i64) -> netloom_core::error::Result<Delta> {
        let cur = self.revision.load(Ordering::SeqCst);
        Ok(Delta { has_changes: cur > since, current_revision: Some(cur) })
    }
    async fn report_status(&self, _s: &Session, r: &StatusReport) -> netloom_core::error::Result<()> {
        self.statuses.lock().unwrap().push(r.status);
        self.postures.lock().unwrap().push(r.posture.as_ref().and_then(|p| p.hostname.clone()));
        if let Some(rev) = r.applied_revision {
            self.applied.lock().unwrap().push(rev);
        }
        Ok(())
    }
    async fn mesh_candidates(&self, _s: &Session, port: u16, eps: &[String]) -> netloom_core::error::Result<()> {
        if self.mesh.lock().unwrap().is_none() {
            return Err(Error::new(ErrorKind::Unsupported, "404"));
        }
        self.candidates.lock().unwrap().push((port, eps.to_vec()));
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

struct Harness {
    handle: ControllerHandle,
    server: Arc<FakeServer>,
    backend: Arc<MockBackend>,
    secrets: Arc<MemoryStore>,
    store: Arc<Mutex<Store>>,
    _dir: tempfile::TempDir,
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
    let handle = controller::spawn(Deps {
        store: store.clone(),
        secrets: secrets.clone(),
        api: Arc::new(Factory(server.clone())),
        backend: backend.clone(),
        local_ips: Arc::new(|| vec!["192.168.70.20".parse().unwrap()]),
        timing: Timing::default(),
        posture: tokio::sync::watch::channel(Some(netloom_core::posture::linux_from("6.8.0", "ana-nb", None))).1,
    });
    Harness { handle, server, backend, secrets, store, _dir: dir }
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
        ClientSettings { server_version: Some("9.0.0".into()), min_client_version: Some("9.0.0".into()) };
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
        ClientSettings { server_version: Some("2.1.0".into()), min_client_version: Some("2.0.0".into()) };
    h.handle.connect();
    let s = wait_for(&h.handle, connected, Duration::from_secs(60)).await;
    let ConnState::Connected(info) = s else { unreachable!() };
    assert_eq!(info.server_version.as_deref(), Some("2.1.0"));
    assert_eq!(info.update_required, None);
}
