//! STUN contra el hub (RFC 5389, solo Binding): dirección pública del equipo y tipo de NAT.
//!
//! Contrato del servidor (`docs/CLIENT_API.md` «NAT traversal: STUN and relay», `backend/app/nat.py`):
//! el hub atiende Binding en UDP `stun_port` y `stun_port + 1` (IPv4 e IPv6) y responde con
//! XOR-MAPPED-ADDRESS. Se pregunta a los dos puertos **desde un mismo socket**:
//!
//! - el mismo puerto público las dos veces: el NAT guarda un mapeo por socket (`cone`, los
//!   enlaces directos pueden andar);
//! - dos puertos distintos: `symmetric`;
//! - el primero no contesta: `blocked` (no hay UDP); solo falla el segundo o el servidor no
//!   tiene STUN: `unknown`. Igual que el agente de referencia (`agent/netloom_mesh_agent.py`).
//!
//! **Qué socket.** El túnel (WireGuard del kernel en Linux, wireguard-nt en Windows) es dueño
//! del puerto UDP de escucha y no deja compartirlo. Por eso:
//!
//! - antes de levantar el túnel se pregunta **desde el puerto de WireGuard** (todavía libre):
//!   así sale además el candidato `srflx` de ese puerto;
//! - con el túnel arriba (refresco periódico y cambio de red) se pregunta desde un puerto
//!   efímero: sirve para el tipo de NAT, no para el candidato (es otro mapeo). Es lo que hace
//!   el agente del servidor, que solo informa el tipo de NAT.
//!
//! La codificación es pura y está testeada; la E/S vive en [`check`].

use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

pub const MAGIC: u32 = 0x2112_A442;
const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Identificador de transacción (96 bits).
pub type TxId = [u8; 12];

/// Tipo de NAT, con los valores que acepta `POST /mesh/candidates` (`nat_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum NatType {
    Cone,
    Symmetric,
    Blocked,
    #[default]
    Unknown,
}

impl NatType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cone => "cone",
            Self::Symmetric => "symmetric",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
        }
    }
}

/// Un Binding request sin atributos.
pub fn binding_request(txid: &TxId) -> [u8; 20] {
    let mut m = [0u8; 20];
    m[0..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // Largo 0: sin atributos.
    m[4..8].copy_from_slice(&MAGIC.to_be_bytes());
    m[8..20].copy_from_slice(txid);
    m
}

/// Dirección que vio el servidor, de un Binding success con **nuestro** `txid`.
/// `None` para cualquier otra cosa (otro tipo, otra transacción, mensaje cortado).
pub fn parse_binding_response(data: &[u8], txid: &TxId) -> Option<SocketAddr> {
    if data.len() < 20 {
        return None;
    }
    let kind = u16::from_be_bytes([data[0], data[1]]);
    let declared = u16::from_be_bytes([data[2], data[3]]) as usize;
    let cookie = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if kind != BINDING_SUCCESS || cookie != MAGIC || &data[8..20] != txid {
        return None;
    }
    let body = &data[20..(20 + declared).min(data.len())];
    let mut plain = None;
    let mut i = 0;
    while i + 4 <= body.len() {
        let attr = u16::from_be_bytes([body[i], body[i + 1]]);
        let size = u16::from_be_bytes([body[i + 2], body[i + 3]]) as usize;
        let Some(value) = body.get(i + 4..i + 4 + size) else { break };
        match attr {
            XOR_MAPPED_ADDRESS => {
                if let Some(a) = decode_address(value, Some(txid)) {
                    return Some(a);
                }
            }
            // Servidores STUN viejos (RFC 3489): el hub de NetLoom manda la XOR.
            MAPPED_ADDRESS if plain.is_none() => plain = decode_address(value, None),
            _ => {}
        }
        i += 4 + size + (4 - size % 4) % 4; // los atributos van alineados a 4 bytes
    }
    plain
}

/// Valor de (XOR-)MAPPED-ADDRESS: `0, familia, puerto, dirección`. Con `txid`, descifra el XOR.
fn decode_address(v: &[u8], txid: Option<&TxId>) -> Option<SocketAddr> {
    if v.len() < 4 {
        return None;
    }
    let magic = MAGIC.to_be_bytes();
    let mut port = u16::from_be_bytes([v[2], v[3]]);
    if txid.is_some() {
        port ^= (MAGIC >> 16) as u16;
    }
    let ip = match v[1] {
        0x01 => {
            let raw: [u8; 4] = v.get(4..8)?.try_into().ok()?;
            let b = if txid.is_some() { std::array::from_fn(|i| raw[i] ^ magic[i]) } else { raw };
            IpAddr::V4(Ipv4Addr::from(b))
        }
        0x02 => {
            let raw: [u8; 16] = v.get(4..20)?.try_into().ok()?;
            let b = match txid {
                Some(t) => {
                    let mut key = [0u8; 16];
                    key[..4].copy_from_slice(&magic);
                    key[4..].copy_from_slice(t);
                    std::array::from_fn(|i| raw[i] ^ key[i])
                }
                None => raw,
            };
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Tipo de NAT a partir de las respuestas de los dos puertos, como el agente de referencia.
pub fn classify(first: Option<SocketAddr>, second: Option<SocketAddr>) -> NatType {
    match (first, second) {
        (None, _) => NatType::Blocked,
        (Some(_), None) => NatType::Unknown,
        (Some(a), Some(b)) if a == b => NatType::Cone,
        _ => NatType::Symmetric,
    }
}

/// Resultado de una prueba STUN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StunReport {
    pub nat: NatType,
    /// Dirección pública del puerto de WireGuard (candidato `srflx`). Solo si se pudo preguntar
    /// desde ese puerto (antes de levantar el túnel).
    pub mapped: Option<SocketAddr>,
    /// El primer puerto contestó: hay UDP con el hub (sirve para volver del relay).
    pub reachable: bool,
}

fn new_txid() -> TxId {
    let mut t = [0u8; 12];
    t.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..12]);
    t
}

/// Un Binding con reenvío: espera hasta `wait` la respuesta a **esta** transacción.
async fn ask(sock: &tokio::net::UdpSocket, server: SocketAddr, wait: Duration) -> Option<SocketAddr> {
    let txid = new_txid();
    let req = binding_request(&txid);
    let deadline = tokio::time::Instant::now() + wait;
    let resend = wait / 3;
    let mut buf = [0u8; 1024];
    let mut next_send = tokio::time::Instant::now();
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return None;
        }
        if now >= next_send {
            sock.send_to(&req, server).await.ok()?;
            next_send = now + resend;
        }
        let until = next_send.min(deadline);
        match tokio::time::timeout_at(until, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, from))) if from == server => {
                if let Some(a) = parse_binding_response(&buf[..n], &txid) {
                    return Some(a);
                }
            }
            Ok(Ok(_)) => {}           // otro origen o respuesta vieja: se ignora
            Ok(Err(_)) => return None, // ICMP «port unreachable» y similares
            Err(_) => {}               // tiempo de reenviar
        }
    }
}

/// Prueba STUN contra `host:port` y `host:port+1`.
///
/// `local_port`: el puerto de WireGuard, si todavía está libre (antes de levantar el túnel).
/// Si no se puede usar, pregunta desde un puerto efímero y no informa candidato.
/// Prefiere IPv4, como el agente. `wait` es por puerto.
pub async fn check(host: &str, port: u16, local_port: Option<u16>, wait: Duration) -> StunReport {
    let Some(second) = port.checked_add(1) else { return StunReport::default() };
    let addrs: Vec<SocketAddr> = match tokio::net::lookup_host((host, port)).await {
        Ok(a) => a.collect(),
        Err(_) => return StunReport::default(),
    };
    let Some(server) = addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied() else {
        return StunReport::default();
    };
    let any: IpAddr = if server.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
    let (sock, on_wg_port) = match local_port {
        Some(p) => match tokio::net::UdpSocket::bind((any, p)).await {
            Ok(s) => (s, true),
            Err(_) => match tokio::net::UdpSocket::bind((any, 0)).await {
                Ok(s) => (s, false),
                Err(_) => return StunReport::default(),
            },
        },
        None => match tokio::net::UdpSocket::bind((any, 0)).await {
            Ok(s) => (s, false),
            Err(_) => return StunReport::default(),
        },
    };
    let a = ask(&sock, server, wait).await;
    let b = match a {
        Some(_) => ask(&sock, SocketAddr::new(server.ip(), second), wait).await,
        None => None,
    };
    StunReport { nat: classify(a, b), mapped: if on_wg_port { a } else { None }, reachable: a.is_some() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TX: TxId = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];

    /// Respuesta como la arma `stun_response` del servidor (`backend/app/nat.py`).
    fn server_reply(txid: &TxId, seen: SocketAddr) -> Vec<u8> {
        let magic = MAGIC.to_be_bytes();
        let (family, xip): (u8, Vec<u8>) = match seen.ip() {
            IpAddr::V4(v4) => (1, v4.octets().iter().zip(magic).map(|(a, b)| a ^ b).collect()),
            IpAddr::V6(v6) => {
                let key: Vec<u8> = magic.iter().chain(txid.iter()).copied().collect();
                (2, v6.octets().iter().zip(key).map(|(a, b)| a ^ b).collect())
            }
        };
        let xport = seen.port() ^ (MAGIC >> 16) as u16;
        let mut value = vec![0, family];
        value.extend(xport.to_be_bytes());
        value.extend(xip);
        let mut attr = XOR_MAPPED_ADDRESS.to_be_bytes().to_vec();
        attr.extend((value.len() as u16).to_be_bytes());
        attr.extend(value);
        let mut m = BINDING_SUCCESS.to_be_bytes().to_vec();
        m.extend((attr.len() as u16).to_be_bytes());
        m.extend(magic);
        m.extend(txid);
        m.extend(attr);
        m
    }

    #[test]
    fn request_is_a_bare_binding_with_the_magic_cookie() {
        let r = binding_request(&TX);
        assert_eq!(&r[0..2], &[0x00, 0x01]);
        assert_eq!(&r[2..4], &[0, 0]);
        assert_eq!(&r[4..8], &[0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(&r[8..], &TX);
    }

    #[test]
    fn decodes_xor_mapped_address_ipv4() {
        let seen: SocketAddr = "203.0.113.7:40211".parse().unwrap();
        assert_eq!(parse_binding_response(&server_reply(&TX, seen), &TX), Some(seen));
    }

    #[test]
    fn decodes_xor_mapped_address_ipv6() {
        let seen: SocketAddr = "[2001:db8::7]:51821".parse().unwrap();
        assert_eq!(parse_binding_response(&server_reply(&TX, seen), &TX), Some(seen));
    }

    #[test]
    fn known_vector_from_rfc_5769() {
        // RFC 5769 §2.2 (IPv4): 192.0.2.1:32853, con su transacción.
        let tx: TxId = [0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae];
        let mut m = vec![0x01, 0x01, 0x00, 0x0c, 0x21, 0x12, 0xa4, 0x42];
        m.extend(tx);
        m.extend([0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43]);
        assert_eq!(parse_binding_response(&m, &tx), Some("192.0.2.1:32853".parse().unwrap()));
    }

    #[test]
    fn transaction_id_must_match() {
        let seen: SocketAddr = "203.0.113.7:40211".parse().unwrap();
        let mut other = TX;
        other[11] ^= 1;
        assert_eq!(parse_binding_response(&server_reply(&other, seen), &TX), None);
    }

    #[test]
    fn rejects_garbage_and_other_messages() {
        let seen: SocketAddr = "203.0.113.7:40211".parse().unwrap();
        let good = server_reply(&TX, seen);
        assert_eq!(parse_binding_response(&good[..19], &TX), None);
        assert_eq!(parse_binding_response(&good[..good.len() - 3], &TX), None, "atributo cortado");
        let mut wrong_type = good.clone();
        wrong_type[1] = 0x11; // Binding error
        assert_eq!(parse_binding_response(&wrong_type, &TX), None);
        let mut wrong_cookie = good.clone();
        wrong_cookie[4] = 0;
        assert_eq!(parse_binding_response(&wrong_cookie, &TX), None);
        // Nuestro propio request no es una respuesta.
        assert_eq!(parse_binding_response(&binding_request(&TX), &TX), None);
        let mut bad_family = good;
        bad_family[25] = 9;
        assert_eq!(parse_binding_response(&bad_family, &TX), None);
    }

    #[test]
    fn skips_unknown_attributes_with_padding() {
        let seen: SocketAddr = "198.51.100.2:1234".parse().unwrap();
        let reply = server_reply(&TX, seen);
        // SOFTWARE (0x8022) de 5 bytes + 3 de relleno antes de XOR-MAPPED-ADDRESS.
        let mut attrs = vec![0x80, 0x22, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0, 0, 0];
        attrs.extend(&reply[20..]);
        let mut m = reply[..20].to_vec();
        m[2..4].copy_from_slice(&(attrs.len() as u16).to_be_bytes());
        m.extend(attrs);
        assert_eq!(parse_binding_response(&m, &TX), Some(seen));
    }

    #[test]
    fn plain_mapped_address_from_old_servers() {
        let mut m = BINDING_SUCCESS.to_be_bytes().to_vec();
        m.extend(12u16.to_be_bytes());
        m.extend(MAGIC.to_be_bytes());
        m.extend(TX);
        m.extend([0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x04, 0xd2, 192, 0, 2, 9]);
        assert_eq!(parse_binding_response(&m, &TX), Some("192.0.2.9:1234".parse().unwrap()));
    }

    #[test]
    fn nat_type_from_both_ports() {
        let a: SocketAddr = "203.0.113.7:40211".parse().unwrap();
        let b: SocketAddr = "203.0.113.7:40999".parse().unwrap();
        assert_eq!(classify(Some(a), Some(a)), NatType::Cone);
        assert_eq!(classify(Some(a), Some(b)), NatType::Symmetric);
        assert_eq!(classify(Some(a), None), NatType::Unknown);
        assert_eq!(classify(None, None), NatType::Blocked);
        assert_eq!(serde_json::to_value(NatType::Symmetric).unwrap(), "symmetric");
        assert_eq!(NatType::default().as_str(), "unknown");
    }

    /// Un hub falso en loopback: el puerto 1 contesta con lo que ve, el 2 con otro puerto.
    async fn fake_hub(symmetric: bool, second_answers: bool) -> u16 {
        use tokio::net::UdpSocket;
        // Dos puertos consecutivos libres.
        let (a, port) = loop {
            let a = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let p = a.local_addr().unwrap().port();
            if p < u16::MAX {
                break (a, p);
            }
        };
        let b = match UdpSocket::bind(("127.0.0.1", port + 1)).await {
            Ok(b) => b,
            Err(_) => return Box::pin(fake_hub(symmetric, second_answers)).await,
        };
        let serve = |s: UdpSocket, shift: u16, answer: bool| async move {
            let mut buf = [0u8; 512];
            while let Ok((n, from)) = s.recv_from(&mut buf).await {
                if !answer || n < 20 {
                    continue;
                }
                let tx: TxId = buf[8..20].try_into().unwrap();
                let seen = SocketAddr::new(from.ip(), from.port().wrapping_add(shift));
                let _ = s.send_to(&server_reply(&tx, seen), from).await;
            }
        };
        tokio::spawn(serve(a, 0, true));
        tokio::spawn(serve(b, if symmetric { 7 } else { 0 }, second_answers));
        port
    }

    #[tokio::test]
    async fn check_against_a_fake_hub() {
        let wait = Duration::from_millis(600);
        let port = fake_hub(false, true).await;
        let r = check("127.0.0.1", port, None, wait).await;
        assert_eq!(r, StunReport { nat: NatType::Cone, mapped: None, reachable: true }, "puerto efímero: sin candidato");

        let port = fake_hub(true, true).await;
        assert_eq!(check("127.0.0.1", port, None, wait).await.nat, NatType::Symmetric);

        let port = fake_hub(false, false).await;
        let r = check("127.0.0.1", port, None, wait).await;
        assert_eq!((r.nat, r.reachable), (NatType::Unknown, true), "solo falla el segundo: hay UDP igual");

        // Desde el puerto de WireGuard (libre): sale el candidato de ese puerto.
        let port = fake_hub(false, true).await;
        let wg = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let wg_port = wg.local_addr().unwrap().port();
        drop(wg);
        let r = check("127.0.0.1", port, Some(wg_port), wait).await;
        assert_eq!(r.nat, NatType::Cone);
        assert_eq!(r.mapped.map(|a| a.port()), Some(wg_port));

        // Puerto ocupado (el túnel ya lo tiene): pregunta igual, sin candidato.
        let port = fake_hub(false, true).await;
        let busy = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
        let r = check("127.0.0.1", port, Some(busy.local_addr().unwrap().port()), wait).await;
        assert_eq!(r, StunReport { nat: NatType::Cone, mapped: None, reachable: true });
    }

    #[tokio::test]
    async fn no_answer_is_blocked() {
        // Un socket que no contesta nunca.
        let silent = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = silent.local_addr().unwrap().port();
        let r = check("127.0.0.1", port, None, Duration::from_millis(300)).await;
        assert_eq!(r.nat, NatType::Blocked);
        assert!(!r.reachable);
        drop(silent);
    }
}
