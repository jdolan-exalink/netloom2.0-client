//! Linux: the app runs as the user and asks `netloom-helper` (a small root service, systemd) to
//! drive WireGuard over a Unix socket (`/run/netloom/helper.sock`, group `netloom`).
//!
//! Protocol: one JSON request per line, one JSON answer per line. Configs and mesh actions are
//! re-validated by the helper (`TunnelConfig::from_wire`, `MeshAction::from_wire`): a local
//! client cannot make it write anything into the `.conf` that the app itself could not.

use super::{TunnelBackend, TunnelStats};
use crate::error::{Error, ErrorKind, Result};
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
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Ok,
    Stats(Option<WireStats>),
    Handshakes(HashMap<String, u64>),
    Error { kind: ErrorKind, message: String },
}

#[derive(Serialize, Deserialize)]
struct WireStats {
    rx_bytes: u64,
    tx_bytes: u64,
    last_handshake_secs: Option<u64>,
}

/// Serves requests until the listener fails. Requests are handled one at a time.
pub async fn serve(listener: UnixListener, backend: Arc<dyn TunnelBackend>) {
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    loop {
        let Ok((stream, _)) = listener.accept().await else { continue };
        let backend = backend.clone();
        let lock = lock.clone();
        tokio::spawn(async move {
            let _ = handle(stream, backend, lock).await;
        });
    }
}

async fn handle(stream: UnixStream, backend: Arc<dyn TunnelBackend>, lock: Arc<tokio::sync::Mutex<()>>) -> std::io::Result<()> {
    let (read, mut write) = stream.into_split();
    let mut reader = BufReader::new(read.take(MAX_LINE + 1));
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).await?;
        if n == 0 {
            return Ok(());
        }
        let too_long = n as u64 > MAX_LINE || !line.ends_with('\n');
        let reply = if too_long {
            refuse(ErrorKind::InvalidConfig, "pedido demasiado largo")
        } else {
            match serde_json::from_str::<Request>(line.trim_end()) {
                Ok(req) => {
                    let _guard = lock.lock().await;
                    dispatch(req, backend.as_ref()).await
                }
                Err(_) => refuse(ErrorKind::InvalidConfig, "pedido inválido"),
            }
        };
        let mut out = serde_json::to_vec(&reply).unwrap_or_default();
        out.push(b'\n');
        write.write_all(&out).await?;
        if too_long {
            return Ok(()); // the rest of that line is not read
        }
        // The `take` limit is per connection: renew it for the next request.
        reader.get_mut().set_limit(MAX_LINE + 1);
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

async fn dispatch(req: Request, backend: &dyn TunnelBackend) -> Reply {
    match req {
        Request::Up { config } => match TunnelConfig::from_wire(&config) {
            Ok(cfg) => from_result(backend.up(&cfg).await, |()| Reply::Ok),
            Err(e) => Reply::Error { kind: e.kind, message: e.message },
        },
        Request::Down => from_result(backend.down().await, |()| Reply::Ok),
        Request::Stats => from_result(backend.stats().await, |s| {
            Reply::Stats(s.map(|s| WireStats { rx_bytes: s.rx_bytes, tx_bytes: s.tx_bytes, last_handshake_secs: s.last_handshake_secs }))
        }),
        Request::PeerHandshakes => from_result(backend.peer_handshakes().await, Reply::Handshakes),
        Request::Mesh { action } => match MeshAction::from_wire(&action) {
            Ok(a) => from_result(backend.apply_mesh(&a).await, |()| Reply::Ok),
            Err(e) => Reply::Error { kind: e.kind, message: e.message },
        },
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
}
