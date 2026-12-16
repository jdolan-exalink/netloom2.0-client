//! Linux: the app runs as the user and asks `netloom-helper` (a small root service, systemd) to
//! drive WireGuard over a Unix socket (`/run/netloom/helper.sock`, group `netloom`).
//!
//! Protocol: one JSON request per line, one JSON answer per line. Configs and mesh actions are
//! re-validated by the helper (`TunnelConfig::from_wire`, `MeshAction::from_wire`): a local
//! client cannot make it write anything into the `.conf` that the app itself could not.

use super::{TunnelBackend, TunnelStats};
use crate::error::{Error, ErrorKind, Result};
use crate::firewall::{InboundRule, WireInbound};
use crate::mesh::{MeshAction, WireMesh};
use crate::wgconf::{TunnelConfig, WireTunnel};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

/// Where the packaged service listens.
pub const SOCKET: &str = "/run/netloom/helper.sock";
/// Longest request accepted (a config is a few KiB).
const MAX_LINE: u64 = 256 * 1024;

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Up { config: WireTunnel },
    Down,
    Stats,
    PeerHandshakes,
    Mesh { action: WireMesh },
    /// Reglas `inbound` del mesh (nftables). Una app vieja no lo manda; un helper viejo lo
    /// rechaza como pedido inválido y la app sigue sin firewall local.
    Inbound { rules: Vec<WireInbound> },
    /// ¿Siguen las reglas del mesh en nftables?
    InboundPresent,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Ok,
    Stats(Option<WireStats>),
    Handshakes(HashMap<String, u64>),
    Present(bool),
    Error { kind: ErrorKind, message: String },
}

#[derive(Serialize, Deserialize)]
struct WireStats {
    rx_bytes: u64,
    tx_bytes: u64,
    last_handshake_secs: Option<u64>,
}

/// Service limits: an idle or flooding client cannot lock the app out.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Connections served at once; more wait in the listen backlog.
    pub max_connections: usize,
    /// Time a client gets to send each request.
    pub read_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self { max_connections: 32, read_timeout: Duration::from_secs(10) }
    }
}

#[derive(Default)]
struct Session {
    /// Who brought the tunnel up: only that user (or root) may drive it while it is up.
    owner: Option<u32>,
    /// The hub's key: mesh actions must never touch that peer.
    hub: Option<String>,
}

/// The helper's state; its lock also serializes every tunnel operation.
pub struct Server {
    backend: Arc<dyn TunnelBackend>,
    session: tokio::sync::Mutex<Session>,
    limits: Limits,
    slots: Arc<tokio::sync::Semaphore>,
}

/// Serves with the default limits until the task is dropped.
pub async fn serve(listener: UnixListener, backend: Arc<dyn TunnelBackend>) {
    Arc::new(Server::new(backend, Limits::default())).serve(listener).await
}

impl Server {
    pub fn new(backend: Arc<dyn TunnelBackend>, limits: Limits) -> Self {
        let slots = Arc::new(tokio::sync::Semaphore::new(limits.max_connections.max(1)));
        Self { backend, session: tokio::sync::Mutex::default(), limits, slots }
    }

    pub async fn serve(self: Arc<Self>, listener: UnixListener) {
        loop {
            let Ok(permit) = self.slots.clone().acquire_owned().await else { return };
            match listener.accept().await {
                Ok((stream, _)) => {
                    let me = self.clone();
                    tokio::spawn(async move {
                        let _ = me.handle(stream).await;
                        drop(permit);
                    });
                }
                // Out of file descriptors and the like: back off instead of spinning.
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// Brings the tunnel down (service stop), waiting for any operation in progress.
    pub async fn shutdown(&self) {
        let mut session = self.session.lock().await;
        let _ = self.backend.down().await;
        *session = Session::default();
    }

    async fn handle(&self, stream: UnixStream) -> std::io::Result<()> {
        let uid = stream.peer_cred().map(|c| c.uid()).unwrap_or(u32::MAX);
        let (read, mut write) = stream.into_split();
        let mut reader = BufReader::new(read.take(MAX_LINE + 1));
        let mut line = String::new();
        loop {
            line.clear();
            let n = match tokio::time::timeout(self.limits.read_timeout, reader.read_line(&mut line)).await {
                Err(_) => return Ok(()), // idle
                Ok(r) => r?,
            };
            if n == 0 {
                return Ok(());
            }
            let too_long = n as u64 > MAX_LINE;
            let last = !line.ends_with('\n'); // EOF after a request without a newline
            let reply = if too_long {
                refuse(ErrorKind::InvalidConfig, "pedido demasiado largo")
            } else {
                match serde_json::from_str::<Request>(line.trim_end()) {
                    Ok(req) => self.request(uid, req).await,
                    Err(_) => refuse(ErrorKind::InvalidConfig, "pedido inválido"),
                }
            };
            let mut out = serde_json::to_vec(&reply).unwrap_or_default();
            out.push(b'\n');
            write.write_all(&out).await?;
            if too_long || last {
                return Ok(());
            }
            // The `take` limit is per connection: renew it for the next request.
            reader.get_mut().set_limit(MAX_LINE + 1);
        }
    }

    async fn request(&self, uid: u32, req: Request) -> Reply {
        let mut session = self.session.lock().await;
        if let Some(owner) = session.owner {
            if uid != 0 && uid != owner {
                return refuse(ErrorKind::Permission, "El túnel lo maneja otra sesión de este equipo.");
            }
        }
        match req {
            Request::Up { config } => {
                let cfg = match TunnelConfig::from_wire(&config) {
                    Ok(c) => c,
                    Err(e) => return Reply::Error { kind: e.kind, message: e.message },
                };
                if cfg.listen_port.is_some_and(|p| p < 1024) {
                    return refuse(ErrorKind::InvalidConfig, "listen_port: tiene que ser 1024 o más");
                }
                let hub = cfg.server_public_key.as_str().to_owned();
                from_result(self.backend.up(&cfg).await, |()| {
                    *session = Session { owner: Some(uid), hub: Some(hub) };
                    Reply::Ok
                })
            }
            Request::Down => from_result(self.backend.down().await, |()| {
                *session = Session::default();
                Reply::Ok
            }),
            Request::Stats => from_result(self.backend.stats().await, |s| {
                Reply::Stats(s.map(|s| WireStats { rx_bytes: s.rx_bytes, tx_bytes: s.tx_bytes, last_handshake_secs: s.last_handshake_secs }))
            }),
            Request::PeerHandshakes => from_result(self.backend.peer_handshakes().await, Reply::Handshakes),
            Request::Mesh { action } => match MeshAction::from_wire(&action) {
                Ok(a) => {
                    let key = match &a {
                        MeshAction::Probe { public_key, .. } | MeshAction::Route { public_key, .. } | MeshAction::Remove { public_key } => public_key,
                    };
                    if session.hub.as_deref() == Some(key.as_str()) {
                        return refuse(ErrorKind::InvalidConfig, "el mesh no puede tocar el enlace con el hub");
                    }
                    from_result(self.backend.apply_mesh(&a).await, |()| Reply::Ok)
                }
                Err(e) => Reply::Error { kind: e.kind, message: e.message },
            },
            Request::Inbound { rules } => match crate::firewall::from_wire(&rules) {
                // Solo filtra lo que entra por el túnel desde IPs de pares: nunca abre nada.
                Ok(r) => from_result(self.backend.apply_inbound(&r).await, |()| Reply::Ok),
                Err(e) => Reply::Error { kind: e.kind, message: e.message },
            },
            Request::InboundPresent => from_result(self.backend.inbound_present().await, Reply::Present),
        }
    }
}

fn refuse(kind: ErrorKind, message: &str) -> Reply {
    Reply::Error { kind, message: message.to_owned() }
}

fn from_result<T>(r: Result<T>, ok: impl FnOnce(T) -> Reply) -> Reply {
    match r {
        Ok(v) => ok(v),
        Err(e) => Reply::Error { kind: e.kind, message: e.message },
    }
}

/// The app's side: each call is one short connection to the helper.
pub struct HelperBackend {
    socket: PathBuf,
}

impl HelperBackend {
    pub fn new(socket: PathBuf) -> Self {
        Self { socket }
    }

    async fn call(&self, req: &Request) -> Result<Reply> {
        let io = async {
            let mut s = UnixStream::connect(&self.socket).await?;
            let mut line = serde_json::to_vec(req).map_err(std::io::Error::other)?;
            line.push(b'\n');
            s.write_all(&line).await?;
            let mut out = String::new();
            BufReader::new(s).read_line(&mut out).await?;
            Ok::<_, std::io::Error>(out)
        };
        let out = match tokio::time::timeout(Duration::from_secs(60), io).await {
            Err(_) => return Err(Error::new(ErrorKind::Tunnel, "netloom-helper no respondió")),
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                return Err(Error::new(
                    ErrorKind::Permission,
                    "Sin permiso para usar netloom-helper: tu usuario tiene que estar en el grupo «netloom» (cerrá sesión y volvé a entrar después de instalar).",
                ))
            }
            Ok(Err(e)) => {
                return Err(Error::new(
                    ErrorKind::Tunnel,
                    format!("No se pudo hablar con netloom-helper ({e}). ¿Está instalado y en marcha? (systemctl status netloom-helper)"),
                ))
            }
            Ok(Ok(out)) => out,
        };
        match serde_json::from_str::<Reply>(out.trim_end()) {
            Ok(Reply::Error { kind, message }) => Err(Error::new(kind, message)),
            Ok(reply) => Ok(reply),
            Err(_) => Err(Error::new(ErrorKind::Tunnel, "Respuesta inválida de netloom-helper")),
        }
    }
}

fn unexpected() -> Error {
    Error::new(ErrorKind::Tunnel, "Respuesta inesperada de netloom-helper")
}

#[async_trait]
impl TunnelBackend for HelperBackend {
    async fn up(&self, cfg: &TunnelConfig) -> Result<()> {
        match self.call(&Request::Up { config: cfg.to_wire() }).await? {
            Reply::Ok => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn down(&self) -> Result<()> {
        match self.call(&Request::Down).await? {
            Reply::Ok => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        match self.call(&Request::Stats).await? {
            Reply::Stats(s) => Ok(s.map(|s| TunnelStats { rx_bytes: s.rx_bytes, tx_bytes: s.tx_bytes, last_handshake_secs: s.last_handshake_secs })),
            _ => Err(unexpected()),
        }
    }

    fn describe(&self) -> String {
        "netloom-helper (wg-quick)".into()
    }

    async fn peer_handshakes(&self) -> Result<HashMap<String, u64>> {
        match self.call(&Request::PeerHandshakes).await? {
            Reply::Handshakes(h) => Ok(h),
            _ => Err(unexpected()),
        }
    }

    async fn apply_mesh(&self, action: &MeshAction) -> Result<()> {
        match self.call(&Request::Mesh { action: action.to_wire() }).await? {
            Reply::Ok => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn apply_inbound(&self, rules: &[InboundRule]) -> Result<()> {
        match self.call(&Request::Inbound { rules: crate::firewall::to_wire(rules) }).await? {
            Reply::Ok => Ok(()),
            _ => Err(unexpected()),
        }
    }

    async fn inbound_present(&self) -> Result<bool> {
        match self.call(&Request::InboundPresent).await? {
            Reply::Present(p) => Ok(p),
            _ => Err(unexpected()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::mock::MockBackend;
    use serde_json::json;

    const K1: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
    const K2: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const K3: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn up(port: Option<u16>) -> Request {
        let mut t = crate::wgconf::ServerConfig::from_json(&json!({
            "peer": {"private_key": K1, "address": "100.79.0.6/32"},
            "server": {"public_key": K2, "endpoint": "vpn.example.com:51820"},
        }))
        .unwrap()
        .tunnel;
        t.listen_port = port;
        Request::Up { config: t.to_wire() }
    }

    fn mesh(key: &str) -> Request {
        Request::Mesh { action: WireMesh::Remove { public_key: key.into() } }
    }

    fn kind(r: &Reply) -> Option<ErrorKind> {
        match r {
            Reply::Error { kind, .. } => Some(*kind),
            _ => None,
        }
    }

    fn server() -> (Server, Arc<MockBackend>) {
        let mock = Arc::new(MockBackend::default());
        (Server::new(mock.clone(), Limits::default()), mock)
    }

    #[tokio::test]
    async fn only_whoever_brought_the_tunnel_up_controls_it() {
        let (s, mock) = server();
        assert_eq!(kind(&s.request(1000, up(None)).await), None);
        // Another member of the group can neither take it over nor tear it down nor read it.
        for req in [up(None), Request::Down, Request::Stats, Request::PeerHandshakes, mesh(K3), Request::Inbound { rules: vec![] }] {
            assert_eq!(kind(&s.request(1001, req).await), Some(ErrorKind::Permission));
        }
        assert!(mock.is_up());
        // The owner and root can.
        assert_eq!(kind(&s.request(1000, Request::Stats).await), None);
        assert_eq!(kind(&s.request(0, Request::Stats).await), None);
        assert_eq!(kind(&s.request(1000, Request::Down).await), None);
        // Once it is down, anyone in the group may bring it up.
        assert_eq!(kind(&s.request(1001, up(None)).await), None);
    }

    #[tokio::test]
    async fn the_mesh_cannot_touch_the_hub_peer() {
        let (s, _) = server();
        s.request(1000, up(None)).await;
        assert_eq!(kind(&s.request(1000, mesh(K2)).await), Some(ErrorKind::InvalidConfig));
        assert_eq!(kind(&s.request(1000, mesh(K3)).await), None);
    }

    #[tokio::test]
    async fn inbound_rules_are_validated_and_applied() {
        let (s, mock) = server();
        s.request(1000, up(None)).await;
        let ok = Request::Inbound { rules: vec![WireInbound { tunnel_ip: "100.79.0.9".into(), all: false, rules: vec![] }] };
        assert_eq!(kind(&s.request(1000, ok).await), None);
        assert_eq!(mock.inbound().unwrap().len(), 1);
        let bad = Request::Inbound { rules: vec![WireInbound { tunnel_ip: "100.79.0.9 drop".into(), all: true, rules: vec![] }] };
        assert_eq!(kind(&s.request(1000, bad).await), Some(ErrorKind::InvalidConfig));
        // Saber si siguen: lo pregunta el controlador cada minuto.
        assert!(matches!(s.request(1000, Request::InboundPresent).await, Reply::Present(true)));
        mock.clear_inbound_externally();
        assert!(matches!(s.request(1000, Request::InboundPresent).await, Reply::Present(false)));
    }

    /// Un helper viejo (anterior a las reglas del mesh) no conoce `inbound`: contesta «pedido
    /// inválido» y sigue atendiendo en la misma conexión. El cliente lo ve como un error (sin
    /// firewall local) y no como un helper caído.
    #[tokio::test]
    async fn an_old_helper_refuses_inbound_and_keeps_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sock");
        let listener = UnixListener::bind(&path).unwrap();
        // El helper viejo: solo sabe `stats`; lo demás es «pedido inválido». Cuenta conexiones.
        let conns = Arc::new(std::sync::atomic::AtomicU32::new(0));
        let c = conns.clone();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::spawn(async move {
                    let (r, mut w) = stream.into_split();
                    let mut lines = BufReader::new(r).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
                        let reply = if v["op"] == "stats" { r#"{"stats":null}"# } else { r#"{"error":{"kind":"invalid_config","message":"pedido inválido"}}"# };
                        w.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                    }
                });
            }
        });
        let client = HelperBackend::new(path.clone());
        let e = client.apply_inbound(&[]).await.unwrap_err();
        assert_eq!(e.kind, ErrorKind::InvalidConfig);
        assert!(client.inbound_present().await.is_err());
        // El helper sigue vivo después del rechazo.
        assert!(client.stats().await.unwrap().is_none());

        // Y el servidor de verdad hace lo mismo con un pedido que no conoce: en una sola
        // conexión, el pedido desconocido se rechaza y el siguiente se atiende.
        let (srv, _) = server();
        let srv = Arc::new(srv);
        let (a, b) = UnixStream::pair().unwrap();
        let handler = tokio::spawn({
            let srv = srv.clone();
            async move { srv.handle(b).await }
        });
        let (r, mut w) = a.into_split();
        let mut lines = BufReader::new(r).lines();
        w.write_all(b"{\"op\":\"teleport\"}\n{\"op\":\"stats\"}\n").await.unwrap();
        let first = lines.next_line().await.unwrap().unwrap();
        assert!(first.contains("invalid_config"), "{first}");
        let second = lines.next_line().await.unwrap().unwrap();
        assert!(!second.contains("error"), "{second}");
        drop(w);
        handler.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn privileged_listen_ports_are_refused() {
        let (s, mock) = server();
        assert_eq!(kind(&s.request(1000, up(Some(53))).await), Some(ErrorKind::InvalidConfig));
        assert!(!mock.is_up());
        assert_eq!(kind(&s.request(1000, up(Some(51821))).await), None);
    }

    #[tokio::test]
    async fn idle_connections_are_dropped_and_do_not_lock_others_out() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let mock = Arc::new(MockBackend::default());
        let limits = Limits { max_connections: 2, read_timeout: Duration::from_millis(200) };
        let s = Arc::new(Server::new(mock, limits));
        tokio::spawn(s.clone().serve(listener));
        // Two idle clients take every slot...
        let _a = UnixStream::connect(&path).await.unwrap();
        let _b = UnixStream::connect(&path).await.unwrap();
        // ...and a real request still gets through once they time out.
        let started = std::time::Instant::now();
        let r = tokio::time::timeout(Duration::from_secs(5), HelperBackend::new(path.clone()).stats()).await;
        assert!(matches!(r, Ok(Ok(None))), "{r:?}");
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[tokio::test]
    async fn a_last_request_without_newline_is_still_answered() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("h.sock");
        let s = Arc::new(Server::new(Arc::new(MockBackend::default()), Limits::default()));
        tokio::spawn(s.serve(UnixListener::bind(&path).unwrap()));
        let mut c = UnixStream::connect(&path).await.unwrap();
        c.write_all(br#"{"op": "stats"}"#).await.unwrap();
        c.shutdown().await.unwrap();
        let mut out = String::new();
        BufReader::new(c).read_line(&mut out).await.unwrap();
        assert!(out.contains("stats"), "{out}");
    }
}
