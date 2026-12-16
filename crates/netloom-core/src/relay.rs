//! Relay de WireGuard sobre TLS (TCP 7773) para redes que bloquean UDP.
//!
//! Contrato del servidor (`docs/CLIENT_API.md` «WireGuard relay over TLS», `backend/app/nat.py`):
//!
//! 1. TLS al puerto del relay con el **mismo certificado que la API** (se fija igual: la huella
//!    SHA-256 del nodo).
//! 2. Una línea: `NLRELAY1 <access_token> [<peer_id>]\n`. El `peer_id` solo si `/settings`
//!    dice `relay_peer: true`. El servidor contesta `OK\n` o `ERR auth\n` y corta; la línea
//!    tiene que llegar en menos de 10 s.
//! 3. Después, cada datagrama de WireGuard viaja como **2 bytes de largo (big-endian) + el
//!    datagrama**, en los dos sentidos. Del otro lado, el hub lo entrega a su WireGuard local.
//!
//! Del lado del equipo hay un proxy UDP en `127.0.0.1:<efímero>`: el peer del hub apunta ahí
//! (`Endpoint = 127.0.0.1:<puerto>`) y el proxy pasa los datagramas por la conexión TLS. Como
//! el agente de referencia, la conexión se abre con el primer datagrama y, si se cae, se vuelve
//! a abrir con el siguiente.
//!
//! [`HubPath`] decide cuándo pasar al relay y cuándo volver a UDP; es lógica pura, testeada.

use crate::secret::Secret;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio::sync::watch;

/// Datagrama más grande que entra en un frame (el largo va en 2 bytes).
pub const MAX_FRAME: usize = 65535;
const HELLO: &str = "NLRELAY1";
/// Lo que el servidor espera la línea de saludo.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);

// ── Protocolo (puro) ─────────────────────────────────────────────────────────

/// Línea de saludo. El token es un JWT: sin espacios ni saltos (si no, no se manda nada).
pub fn hello_line(token: &str, peer_id: Option<i64>) -> Option<Vec<u8>> {
    if token.is_empty() || token.len() > 8192 || token.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return None;
    }
    let mut line = format!("{HELLO} {token}");
    if let Some(id) = peer_id.filter(|id| *id > 0) {
        line.push_str(&format!(" {id}"));
    }
    line.push('\n');
    Some(line.into_bytes())
}

/// Respuesta del servidor al saludo.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HelloReply {
    Ok,
    /// `ERR auth` (token vencido o equipo deshabilitado) o cualquier otra cosa.
    Refused,
}

pub fn parse_hello_reply(line: &[u8]) -> HelloReply {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    if line.strip_suffix(b"\r").unwrap_or(line) == b"OK" {
        HelloReply::Ok
    } else {
        HelloReply::Refused
    }
}

/// Un datagrama como frame: largo (u16, big-endian) + datos. `None` si no entra.
pub fn encode_frame(datagram: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(datagram.len()).ok()?;
    let mut out = Vec::with_capacity(2 + datagram.len());
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(datagram);
    Some(out)
}

/// Arma frames a partir de lo que llega por TCP, en pedazos de cualquier tamaño.
#[derive(Debug, Default)]
pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl FrameDecoder {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// El siguiente datagrama completo, si ya llegó.
    pub fn next_frame(&mut self) -> Option<Vec<u8>> {
        if self.buf.len() < 2 {
            return None;
        }
        let len = u16::from_be_bytes([self.buf[0], self.buf[1]]) as usize;
        if self.buf.len() < 2 + len {
            return None;
        }
        let frame = self.buf[2..2 + len].to_vec();
        self.buf.drain(..2 + len);
        Some(frame)
    }

    /// Bytes esperando completar un frame.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

// ── Camino al hub: UDP → relay → UDP (puro) ───────────────────────────────────

/// Por dónde va el túnel con el hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathMode {
    /// UDP directo al hub (lo de siempre).
    Udp,
    /// Por el relay TLS.
    Relay,
    /// Con el relay andando se volvió a probar UDP: si no hay handshake, vuelve al relay.
    TryingUdp,
}

/// Qué tiene que hacer el controlador con el túnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAction {
    /// Apuntar el peer del hub al proxy local del relay.
    UseRelay,
    /// Apuntar el peer del hub a su endpoint real.
    UseUdp,
}

/// Tiempos del camino al hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PathTiming {
    /// Sin handshake por UDP en este tiempo, se pasa al relay (y al revés al volver a probar).
    pub relay_after: u64,
    /// Con el relay andando, cada cuánto se vuelve a probar UDP (se duplica con cada fallo).
    pub probe_every: u64,
    /// Techo de la espera entre pruebas.
    pub probe_max: u64,
}

impl Default for PathTiming {
    fn default() -> Self {
        Self { relay_after: 10, probe_every: 300, probe_max: 3600 }
    }
}

/// Máquina de estados del camino al hub. El tiempo son segundos de un reloj monótono.
///
/// - `Udp`: sin handshake en `relay_after` y con relay disponible → `Relay` ([`PathAction::UseRelay`]).
/// - `Relay` con handshake: cuando toca probar y UDP contesta (STUN; sin STUN se prueba a
///   ciegas) → `TryingUdp` ([`PathAction::UseUdp`]). Si UDP no contesta, espera otra vuelta.
///   Sin handshake en `relay_after` (el relay tampoco anda) → `Udp`.
/// - `TryingUdp`: con handshake → `Udp` (y se olvidan los fallos); sin handshake en
///   `relay_after` → `Relay` otra vez, con la próxima prueba más lejos (backoff).
#[derive(Debug, Clone)]
pub struct HubPath {
    mode: PathMode,
    since: u64,
    next_probe: u64,
    failures: u32,
    timing: PathTiming,
}

impl HubPath {
    pub fn new(now: u64, timing: PathTiming) -> Self {
        Self { mode: PathMode::Udp, since: now, next_probe: 0, failures: 0, timing }
    }

    pub fn mode(&self) -> PathMode {
        self.mode
    }

    /// El túnel con el hub va (o está por ir) por el relay.
    pub fn via_relay(&self) -> bool {
        self.mode == PathMode::Relay
    }

    /// Ya toca preguntar si UDP volvió (solo con el relay en uso).
    pub fn probe_due(&self, now: u64) -> bool {
        self.mode == PathMode::Relay && now >= self.next_probe
    }

    fn backoff(&self) -> u64 {
        let factor = 1u64 << self.failures.min(10);
        self.timing.probe_every.saturating_mul(factor).min(self.timing.probe_max.max(self.timing.probe_every))
    }

    /// Una vuelta. `handshake`: hay handshake con el hub desde el último cambio de camino.
    /// `udp_ok`: resultado de la prueba de UDP si se hizo (`None`: sin STUN, se prueba a ciegas).
    pub fn step(&mut self, now: u64, handshake: bool, udp_ok: Option<bool>, relay_available: bool) -> Option<PathAction> {
        let waited = now.saturating_sub(self.since);
        match self.mode {
            PathMode::Udp => {
                if handshake {
                    self.since = now;
                    None
                } else if relay_available && waited >= self.timing.relay_after {
                    self.mode = PathMode::Relay;
                    self.since = now;
                    self.next_probe = now + self.backoff();
                    Some(PathAction::UseRelay)
                } else {
                    None
                }
            }
            PathMode::Relay => {
                if !handshake {
                    if waited >= self.timing.relay_after {
                        // El relay tampoco contesta: se vuelve a UDP (lo de siempre).
                        self.mode = PathMode::Udp;
                        self.since = now;
                        return Some(PathAction::UseUdp);
                    }
                    return None;
                }
                self.since = now;
                if now < self.next_probe {
                    return None;
                }
                match udp_ok {
                    Some(false) => {
                        self.next_probe = now + self.backoff();
                        None
                    }
                    _ => {
                        self.mode = PathMode::TryingUdp;
                        Some(PathAction::UseUdp)
                    }
                }
            }
            PathMode::TryingUdp => {
                if handshake {
                    self.mode = PathMode::Udp;
                    self.failures = 0;
                    self.since = now;
                    None
                } else if waited >= self.timing.relay_after {
                    self.mode = PathMode::Relay;
                    self.failures = self.failures.saturating_add(1);
                    self.since = now;
                    self.next_probe = now + self.backoff();
                    Some(PathAction::UseRelay)
                } else {
                    None
                }
            }
        }
    }
}

// ── Proxy (E/S) ──────────────────────────────────────────────────────────────

/// Un flujo bidireccional (TLS en producción, TCP o memoria en tests).
pub trait RelayStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> RelayStream for T {}

/// Abre la conexión con el relay (TCP + TLS con la huella fijada).
#[async_trait::async_trait]
pub trait RelayDialer: Send + Sync {
    async fn dial(&self) -> std::io::Result<Box<dyn RelayStream>>;
}

/// Estado del proxy, para el log y la interfaz.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayLink {
    /// Esperando el primer datagrama de WireGuard.
    Idle,
    Connected,
    /// El servidor rechazó el saludo (token vencido o equipo deshabilitado).
    Refused,
    /// No se pudo conectar; se reintenta con el próximo datagrama.
    Failed(String),
}

/// El proxy en marcha. Al soltarlo se corta todo.
pub struct RelayProxy {
    local: SocketAddr,
    state: watch::Receiver<RelayLink>,
    task: tokio::task::JoinHandle<()>,
}

impl RelayProxy {
    /// Adónde apuntar el peer del hub (`127.0.0.1:<puerto>`).
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn link(&self) -> RelayLink {
        self.state.borrow().clone()
    }
}

impl Drop for RelayProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Levanta el proxy local. `token`: el access token vigente (se lee en cada conexión).
/// `wg_port`: el `ListenPort` del túnel. El socket queda *conectado* a `127.0.0.1:wg_port`: el
/// sistema descarta lo que llegue de cualquier otro origen y las respuestas del hub solo van
/// ahí, así otro proceso del equipo no puede meter paquetes ni llevarse la vuelta.
pub async fn start(dialer: Arc<dyn RelayDialer>, token: watch::Receiver<Secret>, peer_id: Option<i64>, wg_port: u16) -> std::io::Result<RelayProxy> {
    let udp = UdpSocket::bind(("127.0.0.1", 0)).await?;
    udp.connect(("127.0.0.1", wg_port)).await?;
    let local = udp.local_addr()?;
    let (tx, rx) = watch::channel(RelayLink::Idle);
    let task = tokio::spawn(run(udp, dialer, token, peer_id, tx));
    Ok(RelayProxy { local, state: rx, task })
}

async fn run(udp: UdpSocket, dialer: Arc<dyn RelayDialer>, token: watch::Receiver<Secret>, peer_id: Option<i64>, state: watch::Sender<RelayLink>) {
    let mut buf = vec![0u8; MAX_FRAME];
    loop {
        // La conexión se abre con un datagrama de WireGuard (como el agente de referencia).
        let n = match udp.recv(&mut buf).await {
            Ok(n) => n,
            // ICMP «puerto inalcanzable» de un envío anterior (WireGuard todavía no escucha).
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => continue,
            Err(_) => return,
        };
        let first = buf[..n].to_vec();
        match connect(dialer.as_ref(), &token, peer_id).await {
            Ok(stream) => {
                state.send_replace(RelayLink::Connected);
                let why = shuttle(&udp, stream, first, &mut buf).await;
                state.send_replace(RelayLink::Failed(why));
            }
            Err(ConnectError::Refused) => {
                state.send_replace(RelayLink::Refused);
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
            Err(ConnectError::Io(e)) => {
                state.send_replace(RelayLink::Failed(e));
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }
}

enum ConnectError {
    Refused,
    Io(String),
}

async fn connect(dialer: &dyn RelayDialer, token: &watch::Receiver<Secret>, peer_id: Option<i64>) -> Result<Box<dyn RelayStream>, ConnectError> {
    let hello = hello_line(token.borrow().expose(), peer_id).ok_or(ConnectError::Refused)?;
    let io = async {
        let mut s = dialer.dial().await.map_err(|e| ConnectError::Io(e.to_string()))?;
        s.write_all(&hello).await.map_err(|e| ConnectError::Io(e.to_string()))?;
        s.flush().await.map_err(|e| ConnectError::Io(e.to_string()))?;
        let mut line = Vec::with_capacity(16);
        let mut byte = [0u8; 1];
        // Byte a byte: lo que sigue a la línea ya son frames.
        while line.len() < 64 && !line.ends_with(b"\n") {
            match s.read(&mut byte).await {
                Ok(0) => break,
                Ok(_) => line.push(byte[0]),
                Err(e) => return Err(ConnectError::Io(e.to_string())),
            }
        }
        match parse_hello_reply(&line) {
            HelloReply::Ok => Ok(s),
            HelloReply::Refused => Err(ConnectError::Refused),
        }
    };
    tokio::time::timeout(HELLO_TIMEOUT + Duration::from_secs(5), io)
        .await
        .unwrap_or_else(|_| Err(ConnectError::Io("el relay no respondió".into())))
}

/// Pasa datagramas entre WireGuard y el relay hasta que algo se corta. Devuelve el motivo.
async fn shuttle(udp: &UdpSocket, stream: Box<dyn RelayStream>, first: Vec<u8>, buf: &mut [u8]) -> String {
    let (mut rd, mut wr) = tokio::io::split(stream);
    if let Some(f) = encode_frame(&first) {
        if let Err(e) = wr.write_all(&f).await {
            return e.to_string();
        }
    }
    let mut dec = FrameDecoder::default();
    let mut rbuf = vec![0u8; 16 * 1024];
    loop {
        tokio::select! {
            r = udp.recv(buf) => match r {
                Ok(n) => {
                    let Some(f) = encode_frame(&buf[..n]) else { continue };
                    if let Err(e) = wr.write_all(&f).await {
                        return e.to_string();
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {}
                Err(e) => return e.to_string(),
            },
            r = rd.read(&mut rbuf) => match r {
                Ok(0) => return "el relay cerró la conexión".into(),
                Ok(n) => {
                    dec.push(&rbuf[..n]);
                    while let Some(frame) = dec.next_frame() {
                        let _ = udp.send(&frame).await;
                    }
                }
                Err(e) => return e.to_string(),
            },
        }
    }
}

/// Conexión TLS al relay del hub, con las mismas reglas que la API (huella fijada).
///
/// Se conecta a direcciones ya resueltas (antes de levantar el túnel): con el túnel caído o
/// con el DNS adentro del túnel, resolver acá no anda. El nombre queda solo para SNI y para
/// verificar el certificado. Esas mismas IPs son las que salen de los AllowedIPs.
pub struct TlsDialer {
    pub addrs: Vec<SocketAddr>,
    /// Nombre del servidor (SNI y verificación del certificado), nunca se resuelve.
    pub server_name: String,
    pub config: Arc<rustls::ClientConfig>,
}

async fn connect_any(addrs: &[SocketAddr]) -> std::io::Result<tokio::net::TcpStream> {
    let mut last = std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "el relay no tiene direcciones");
    for a in addrs {
        match tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(*a)).await {
            Ok(Ok(s)) => return Ok(s),
            Ok(Err(e)) => last = e,
            Err(_) => last = std::io::Error::new(std::io::ErrorKind::TimedOut, "sin respuesta del relay"),
        }
    }
    Err(last)
}

#[async_trait::async_trait]
impl RelayDialer for TlsDialer {
    async fn dial(&self) -> std::io::Result<Box<dyn RelayStream>> {
        let name = rustls::pki_types::ServerName::try_from(self.server_name.clone())
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string()))?;
        let tcp = connect_any(&self.addrs).await?;
        let _ = tcp.set_nodelay(true);
        let tls = tokio::time::timeout(Duration::from_secs(10), tokio_rustls::TlsConnector::from(self.config.clone()).connect(name, tcp))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "TLS del relay sin respuesta"))??;
        Ok(Box::new(tls))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hello_carries_the_token_and_the_peer_id_only_when_asked() {
        assert_eq!(hello_line("eyJ.a.b", None).unwrap(), b"NLRELAY1 eyJ.a.b\n");
        assert_eq!(hello_line("eyJ.a.b", Some(12)).unwrap(), b"NLRELAY1 eyJ.a.b 12\n");
        // Nada que pueda partir la línea o agregar campos.
        for bad in ["", "a b", "a\nOK", "a\tb"] {
            assert!(hello_line(bad, None).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn hello_reply() {
        assert_eq!(parse_hello_reply(b"OK\n"), HelloReply::Ok);
        assert_eq!(parse_hello_reply(b"OK\r\n"), HelloReply::Ok);
        assert_eq!(parse_hello_reply(b"ERR auth\n"), HelloReply::Refused);
        assert_eq!(parse_hello_reply(b""), HelloReply::Refused);
        assert_eq!(parse_hello_reply(b"OKAY\n"), HelloReply::Refused);
    }

    #[test]
    fn frames_are_a_big_endian_length_plus_the_datagram() {
        assert_eq!(encode_frame(b"abc").unwrap(), [0, 3, b'a', b'b', b'c']);
        assert_eq!(encode_frame(&[]).unwrap(), [0, 0]);
        let big = vec![7u8; 300];
        assert_eq!(&encode_frame(&big).unwrap()[..2], &[1, 44]);
        assert_eq!(encode_frame(&vec![0u8; MAX_FRAME]).unwrap().len(), MAX_FRAME + 2);
        assert!(encode_frame(&vec![0u8; MAX_FRAME + 1]).is_none());
    }

    #[test]
    fn decoder_handles_split_and_coalesced_frames() {
        let mut stream = Vec::new();
        for d in [&b"hola"[..], b"", &[9u8; 1000][..]] {
            stream.extend(encode_frame(d).unwrap());
        }
        // Byte a byte.
        let mut dec = FrameDecoder::default();
        let mut out = Vec::new();
        for b in &stream {
            dec.push(std::slice::from_ref(b));
            while let Some(f) = dec.next_frame() {
                out.push(f);
            }
        }
        assert_eq!(out, vec![b"hola".to_vec(), vec![], vec![9u8; 1000]]);
        assert_eq!(dec.pending(), 0);
        // Todo junto.
        let mut dec = FrameDecoder::default();
        dec.push(&stream);
        assert_eq!(dec.next_frame().unwrap(), b"hola");
        assert_eq!(dec.next_frame().unwrap(), b"");
        assert_eq!(dec.next_frame().unwrap().len(), 1000);
        assert_eq!(dec.next_frame(), None);
        // Medio frame queda esperando.
        dec.push(&[0, 5, 1, 2]);
        assert_eq!(dec.next_frame(), None);
        assert_eq!(dec.pending(), 4);
        dec.push(&[3, 4, 5]);
        assert_eq!(dec.next_frame().unwrap(), [1, 2, 3, 4, 5]);
    }

    fn timing() -> PathTiming {
        PathTiming { relay_after: 10, probe_every: 300, probe_max: 1200 }
    }

    #[test]
    fn udp_without_handshake_goes_to_the_relay_only_if_there_is_one() {
        let mut p = HubPath::new(0, timing());
        assert_eq!(p.step(5, false, None, true), None);
        // Sin relay (servidor viejo o sin TLS): se queda en UDP, como siempre.
        assert_eq!(p.step(30, false, None, false), None);
        assert_eq!(p.mode(), PathMode::Udp);
        let mut p = HubPath::new(0, timing());
        assert_eq!(p.step(10, false, None, true), Some(PathAction::UseRelay));
        assert!(p.via_relay());
        // Con handshake por UDP nunca pasa al relay.
        let mut p = HubPath::new(0, timing());
        assert_eq!(p.step(10, true, None, true), None);
        assert_eq!(p.step(19, false, None, true), None);
    }

    #[test]
    fn udp_to_relay_to_udp() {
        let mut p = HubPath::new(0, timing());
        assert_eq!(p.step(10, false, None, true), Some(PathAction::UseRelay));
        // El relay anda; todavía no toca probar.
        assert_eq!(p.step(15, true, None, true), None);
        assert!(!p.probe_due(200));
        assert!(p.probe_due(310));
        // UDP sigue bloqueado (STUN sin respuesta): se queda y espera otra vuelta.
        assert_eq!(p.step(310, true, Some(false), true), None);
        assert!(!p.probe_due(500) && p.probe_due(610));
        // UDP volvió: se prueba.
        assert_eq!(p.step(610, true, Some(true), true), Some(PathAction::UseUdp));
        assert_eq!(p.mode(), PathMode::TryingUdp);
        assert!(!p.via_relay());
        // Handshake por UDP: listo.
        assert_eq!(p.step(615, true, None, true), None);
        assert_eq!(p.mode(), PathMode::Udp);
    }

    #[test]
    fn failed_udp_retry_goes_back_to_the_relay_with_backoff() {
        let mut p = HubPath::new(0, timing());
        p.step(10, false, None, true);
        assert_eq!(p.step(310, true, None, true), Some(PathAction::UseUdp), "sin STUN se prueba a ciegas");
        assert_eq!(p.step(315, false, None, true), None);
        assert_eq!(p.step(320, false, None, true), Some(PathAction::UseRelay));
        assert!(p.via_relay());
        // La próxima prueba, al doble (600 s), y así hasta el techo.
        assert!(!p.probe_due(919) && p.probe_due(920));
        assert_eq!(p.step(920, true, None, true), Some(PathAction::UseUdp));
        assert_eq!(p.step(930, false, None, true), Some(PathAction::UseRelay));
        assert!(!p.probe_due(2129) && p.probe_due(2130), "1200 s de techo");
        // Cuando UDP anda, se olvidan los fallos.
        assert_eq!(p.step(2130, true, None, true), Some(PathAction::UseUdp));
        p.step(2131, true, None, true);
        assert_eq!(p.mode(), PathMode::Udp);
        assert_eq!(p.step(2135, false, None, true), None);
        assert_eq!(p.step(2141, false, None, true), Some(PathAction::UseRelay));
        assert!(!p.probe_due(2440) && p.probe_due(2441), "de nuevo 300 s");
    }

    #[test]
    fn dead_relay_goes_back_to_udp() {
        let mut p = HubPath::new(0, timing());
        p.step(10, false, None, true);
        assert_eq!(p.step(15, false, None, true), None);
        assert_eq!(p.step(20, false, None, true), Some(PathAction::UseUdp));
        assert_eq!(p.mode(), PathMode::Udp);
    }

    // ── Proxy contra un relay falso (TCP plano, mismo framing que `nat.py`) ──

    struct TcpDialer(SocketAddr);

    #[async_trait::async_trait]
    impl RelayDialer for TcpDialer {
        async fn dial(&self) -> std::io::Result<Box<dyn RelayStream>> {
            Ok(Box::new(tokio::net::TcpStream::connect(self.0).await?))
        }
    }

    /// Relay falso: valida el saludo y devuelve cada frame dado vuelta ("eco").
    async fn fake_relay(expect: &'static str) -> (SocketAddr, tokio::sync::mpsc::Receiver<String>) {
        use tokio::io::AsyncBufReadExt;
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut r = tokio::io::BufReader::new(s);
                    let mut line = String::new();
                    r.read_line(&mut line).await.unwrap();
                    let _ = tx.send(line.clone()).await;
                    if line != expect {
                        let _ = r.get_mut().write_all(b"ERR auth\n").await;
                        return;
                    }
                    r.get_mut().write_all(b"OK\n").await.unwrap();
                    loop {
                        let mut head = [0u8; 2];
                        if r.read_exact(&mut head).await.is_err() {
                            return;
                        }
                        let mut d = vec![0u8; u16::from_be_bytes(head) as usize];
                        r.read_exact(&mut d).await.unwrap();
                        d.reverse();
                        r.get_mut().write_all(&encode_frame(&d).unwrap()).await.unwrap();
                    }
                });
            }
        });
        (addr, rx)
    }

    fn wg_port(s: &UdpSocket) -> u16 {
        s.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn only_the_tunnel_port_can_use_the_proxy() {
        let (addr, mut hellos) = fake_relay("NLRELAY1 t\n").await;
        let (_tx, token) = watch::channel(Secret::new("t"));
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy = start(Arc::new(TcpDialer(addr)), token, None, wg_port(&wg)).await.unwrap();
        // Otro proceso del equipo: no abre el relay ni recibe nada.
        let intruder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        intruder.send_to(b"meto", proxy.local_addr()).await.unwrap();
        assert!(tokio::time::timeout(Duration::from_millis(300), hellos.recv()).await.is_err(), "no abre el relay");
        assert_eq!(proxy.link(), RelayLink::Idle);
        // WireGuard sí; la vuelta llega solo a WireGuard.
        wg.send_to(b"hola", proxy.local_addr()).await.unwrap();
        assert_eq!(hellos.recv().await.unwrap(), "NLRELAY1 t\n");
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), wg.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"aloh");
        // Con el relay abierto, lo del intruso tampoco pasa ni recibe respuestas.
        intruder.send_to(b"xy", proxy.local_addr()).await.unwrap();
        wg.send_to(b"ab", proxy.local_addr()).await.unwrap();
        let (n, _) = tokio::time::timeout(Duration::from_secs(5), wg.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"ba", "lo del intruso no llegó al relay");
        assert!(tokio::time::timeout(Duration::from_millis(300), intruder.recv_from(&mut buf)).await.is_err());
    }

    /// El dialer se conecta a la IP ya resuelta: un nombre que no existe (`.invalid` nunca
    /// resuelve) va solo como SNI. El relay falso recibe la conexión TCP.
    #[tokio::test]
    async fn tls_dialer_never_resolves_the_name() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let accepted = tokio::spawn(async move { l.accept().await.is_ok() });
        let config = crate::api::tls_config(&crate::profile::TlsMode::Insecure).unwrap();
        let d = TlsDialer { addrs: vec![addr], server_name: "relay.netloom.invalid".into(), config: Arc::new(config) };
        // El TLS no termina (el otro lado no habla TLS); lo que importa es adónde se conectó.
        let _ = tokio::time::timeout(Duration::from_secs(2), d.dial()).await;
        assert!(accepted.await.unwrap());
        // Sin direcciones no hay a quién llamar (y no se intenta resolver nada).
        let none = TlsDialer { addrs: vec![], server_name: "relay.netloom.invalid".into(), config: d.config.clone() };
        assert!(none.dial().await.is_err());
    }

    #[tokio::test]
    async fn proxy_carries_datagrams_over_the_relay() {
        let (addr, mut hellos) = fake_relay("NLRELAY1 tok 7\n").await;
        let (_tx, token) = watch::channel(Secret::new("tok"));
        // "WireGuard": un socket local que le habla al proxy.
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy = start(Arc::new(TcpDialer(addr)), token, Some(7), wg_port(&wg)).await.unwrap();
        assert!(proxy.local_addr().ip().is_loopback());
        assert_eq!(proxy.link(), RelayLink::Idle);
        wg.send_to(b"handshake", proxy.local_addr()).await.unwrap();
        assert_eq!(hellos.recv().await.unwrap(), "NLRELAY1 tok 7\n");
        let mut buf = [0u8; 64];
        let (n, from) = tokio::time::timeout(Duration::from_secs(5), wg.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"ekahsdnah");
        assert_eq!(from, proxy.local_addr());
        assert_eq!(proxy.link(), RelayLink::Connected);
        // Varios seguidos, incluido uno grande.
        let big = vec![1u8; 1400];
        wg.send_to(b"ab", proxy.local_addr()).await.unwrap();
        wg.send_to(&big, proxy.local_addr()).await.unwrap();
        let mut buf = vec![0u8; 2000];
        let (n, _) = wg.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ba");
        let (n, _) = wg.recv_from(&mut buf).await.unwrap();
        assert_eq!(n, 1400);
    }

    #[tokio::test]
    async fn refused_hello_is_reported_and_retried_with_the_new_token() {
        let (addr, mut hellos) = fake_relay("NLRELAY1 nuevo\n").await;
        let (tx, token) = watch::channel(Secret::new("viejo"));
        let wg = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy = start(Arc::new(TcpDialer(addr)), token, None, wg_port(&wg)).await.unwrap();
        wg.send_to(b"x", proxy.local_addr()).await.unwrap();
        assert_eq!(hellos.recv().await.unwrap(), "NLRELAY1 viejo\n");
        let mut st = proxy.state.clone();
        tokio::time::timeout(Duration::from_secs(5), st.wait_for(|s| *s == RelayLink::Refused)).await.unwrap().unwrap();
        // Token renovado: el próximo intento lo usa.
        tx.send_replace(Secret::new("nuevo"));
        wg.send_to(b"yz", proxy.local_addr()).await.unwrap();
        assert_eq!(hellos.recv().await.unwrap(), "NLRELAY1 nuevo\n");
        let mut buf = [0u8; 8];
        let (n, _) = tokio::time::timeout(Duration::from_secs(15), wg.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], b"zy");
    }

    #[tokio::test]
    async fn dropping_the_proxy_frees_the_port() {
        let (addr, _h) = fake_relay("NLRELAY1 t\n").await;
        let (_tx, token) = watch::channel(Secret::new("t"));
        let proxy = start(Arc::new(TcpDialer(addr)), token, None, 9).await.unwrap();
        let local = proxy.local_addr();
        drop(proxy);
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(std::net::UdpSocket::bind(local).is_ok());
    }
}
