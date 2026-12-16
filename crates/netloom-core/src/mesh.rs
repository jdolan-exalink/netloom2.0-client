//! Mesh de NetLoom 2.0: enlaces WireGuard directos entre equipos, con el hub como respaldo.
//!
//! Contrato del servidor (`docs/superpowers/specs/2026-12-01-mesh-design.md` en NetLoom 2.0):
//!
//! 1. El equipo reporta sus candidatos: `POST /mesh/candidates {peer_id, listen_port, local_endpoints}`.
//! 2. Pide con quién puede ir directo: `GET /mesh?peer_id=` → `{enabled, peers: [...]}`.
//!    El primer endpoint de cada par es el que el hub ve (detrás del NAT), como un STUN.
//! 3. Por cada par prueba los endpoints en orden. Mientras prueba, el peer directo no tiene
//!    AllowedIPs, así que el tráfico sigue yendo por el hub. Cuando hay handshake, le asigna
//!    `tunnel_ip/32`: WireGuard prefiere la ruta más específica y el tráfico pasa a ir directo.
//! 4. Si no hay handshake en [`DIRECT_TIMEOUT`] con ningún endpoint, quita el peer (vuelve el hub)
//!    y reintenta después de [`BACKOFF`].
//! 5. Reporta `POST /mesh/status {peer_id, direct, relayed}` para el mapa del panel.
//!
//! Este módulo es lógica pura: recibe la lista deseada y los handshakes, y devuelve las
//! acciones a aplicar en el backend. Así se testea sin WireGuard ni privilegios.

use crate::error::{Error, ErrorKind, Result};
use crate::wgconf::{PublicKey, WgKey};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

/// Segundos sin handshake antes de probar el siguiente endpoint.
pub const DIRECT_TIMEOUT: u64 = 20;
/// Segundos antes de volver a intentar un par que quedó por el hub.
pub const BACKOFF: u64 = 60;
/// Un handshake de hace menos de esto indica enlace vivo (WireGuard renueva cada 2 min).
pub const HANDSHAKE_FRESH: u64 = 180;
/// Puerto local por defecto para WireGuard cuando el mesh está activo.
pub const DEFAULT_LISTEN_PORT: u16 = 51821;

/// Un equipo con el que el servidor autoriza un enlace directo. Todo validado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MeshPeer {
    pub peer_id: i64,
    pub name: String,
    pub public_key: PublicKey,
    pub tunnel_ip: IpAddr,
    pub endpoints: Vec<SocketAddr>,
    pub keepalive: u16,
    /// Clave precompartida del par (post-cuántico): el servidor la manda si ambos extremos la soportan.
    pub preshared_key: Option<WgKey>,
    /// Qué puede abrir este par en el equipo (`inbound`); lo aplica el firewall local.
    pub inbound: crate::firewall::Access,
}

/// Respuesta de `GET /mesh`, validada. Los pares inválidos se descartan con aviso.
#[derive(Debug, Clone, Default)]
pub struct MeshPlan {
    pub enabled: bool,
    pub peers: Vec<MeshPeer>,
    pub warnings: Vec<String>,
}

impl MeshPlan {
    pub fn from_json(v: &Value) -> Result<Self> {
        let enabled = v
            .get("enabled")
            .and_then(Value::as_bool)
            .ok_or_else(|| Error::new(ErrorKind::Server, "Respuesta de mesh sin 'enabled'."))?;
        let mut plan = MeshPlan { enabled, ..Default::default() };
        if !enabled {
            return Ok(plan);
        }
        for raw in v.get("peers").and_then(Value::as_array).into_iter().flatten() {
            match parse_peer(raw) {
                Ok(p) => plan.peers.push(p),
                Err(e) => plan.warnings.push(format!("par de mesh descartado: {}", e.message)),
            }
        }
        Ok(plan)
    }
}

fn parse_peer(v: &Value) -> Result<MeshPeer> {
    let bad = |m: &str| Error::new(ErrorKind::InvalidConfig, m.to_owned());
    let peer_id = v.get("peer_id").and_then(Value::as_i64).ok_or_else(|| bad("sin peer_id"))?;
    let name: String = v
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_control())
        .take(80)
        .collect();
    let public_key = PublicKey::parse("mesh.public_key", v.get("public_key").and_then(Value::as_str).unwrap_or(""))?;
    let tunnel_ip: IpAddr = v
        .get("tunnel_ip")
        .and_then(Value::as_str)
        .and_then(|s| s.split('/').next())
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("tunnel_ip inválida"))?;
    let endpoints: Vec<SocketAddr> = v
        .get("endpoints")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str()?.parse::<SocketAddr>().ok())
        .filter(|a| a.port() != 0 && !a.ip().is_unspecified())
        .take(8)
        .collect();
    if endpoints.is_empty() {
        return Err(bad("sin endpoints válidos"));
    }
    let keepalive = v.get("persistent_keepalive").and_then(Value::as_u64).unwrap_or(5).clamp(1, 120) as u16;
    let preshared_key = match v.get("preshared_key").and_then(Value::as_str) {
        Some(k) if !k.trim().is_empty() => Some(WgKey::parse("mesh.preshared_key", k)?),
        _ => None,
    };
    let inbound = crate::firewall::Access::from_json(v.get("inbound"));
    Ok(MeshPeer { peer_id, name, public_key, tunnel_ip, endpoints, keepalive, preshared_key, inbound })
}

/// Cambio a aplicar en la interfaz WireGuard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeshAction {
    /// Crear/actualizar el peer directo apuntando a `endpoint`, **sin** AllowedIPs: el
    /// keepalive dispara el handshake y el tráfico sigue por el hub mientras tanto.
    /// `preshared_key`: la del par, o `None` para quitarla (el otro extremo no la soporta).
    Probe { public_key: String, endpoint: SocketAddr, keepalive: u16, preshared_key: Option<WgKey> },
    /// Hay handshake: el tráfico hacia `tunnel_ip/32` pasa a ir directo.
    Route { public_key: String, tunnel_ip: IpAddr },
    /// Quitar el peer directo (el tráfico vuelve al hub).
    Remove { public_key: String },
}

/// `MeshAction` as it crosses the local socket to the Linux helper; validated on arrival.
#[derive(Clone, Serialize, serde::Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum WireMesh {
    Probe { public_key: String, endpoint: String, keepalive: u16, #[serde(default)] preshared_key: Option<String> },
    Route { public_key: String, tunnel_ip: String },
    Remove { public_key: String },
}

impl std::fmt::Debug for WireMesh {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Probe { public_key, endpoint, .. } => write!(f, "Probe({public_key}, {endpoint})"),
            Self::Route { public_key, tunnel_ip } => write!(f, "Route({public_key}, {tunnel_ip})"),
            Self::Remove { public_key } => write!(f, "Remove({public_key})"),
        }
    }
}

impl MeshAction {
    pub fn to_wire(&self) -> WireMesh {
        match self {
            Self::Probe { public_key, endpoint, keepalive, preshared_key } => WireMesh::Probe {
                public_key: public_key.clone(),
                endpoint: endpoint.to_string(),
                keepalive: *keepalive,
                preshared_key: preshared_key.as_ref().map(|k| k.expose().to_owned()),
            },
            Self::Route { public_key, tunnel_ip } => WireMesh::Route { public_key: public_key.clone(), tunnel_ip: tunnel_ip.to_string() },
            Self::Remove { public_key } => WireMesh::Remove { public_key: public_key.clone() },
        }
    }

    pub fn from_wire(w: &WireMesh) -> crate::error::Result<Self> {
        use crate::error::{Error, ErrorKind};
        let bad = |m: &str| Error::new(ErrorKind::InvalidConfig, m.to_owned());
        let key = |k: &str| crate::wgconf::PublicKey::parse("public_key", k).map(|p| p.as_str().to_owned());
        Ok(match w {
            WireMesh::Probe { public_key, endpoint, keepalive, preshared_key } => {
                if *keepalive > 3600 {
                    return Err(bad("keepalive fuera de rango"));
                }
                Self::Probe {
                    public_key: key(public_key)?,
                    endpoint: endpoint.parse().map_err(|_| bad("endpoint: se espera IP:puerto"))?,
                    keepalive: *keepalive,
                    preshared_key: preshared_key.as_deref().map(|k| WgKey::parse("preshared_key", k)).transpose()?,
                }
            }
            WireMesh::Route { public_key, tunnel_ip } => Self::Route {
                public_key: key(public_key)?,
                tunnel_ip: tunnel_ip.parse().map_err(|_| bad("tunnel_ip: se espera una IP"))?,
            },
            WireMesh::Remove { public_key } => Self::Remove { public_key: key(public_key)? },
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LinkMode {
    Trying,
    Direct,
    Relayed,
}

/// Estado de un enlace, para la UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MeshLinkView {
    pub peer_id: i64,
    pub name: String,
    pub tunnel_ip: String,
    pub mode: LinkMode,
    /// Endpoint en uso (o el que se está probando).
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone)]
struct PeerState {
    peer: MeshPeer,
    mode: LinkMode,
    idx: usize,
    since: u64,
    retry_at: u64,
}

/// Máquina de estados por par: probando endpoint i → directo, o por el hub con reintento.
#[derive(Debug, Default)]
pub struct Mesh {
    state: HashMap<i64, PeerState>,
}

/// Resultado de una vuelta de reconciliación.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    pub actions: Vec<MeshAction>,
    pub direct: Vec<i64>,
    pub relayed: Vec<i64>,
    /// Eventos para el log ("DIRECT con X", "sin camino directo a Y").
    pub events: Vec<String>,
}

impl Mesh {
    /// Compara lo deseado con lo que hay y devuelve qué hacer.
    ///
    /// `handshakes`: clave pública → unix del último handshake (0 = nunca), de `wg show`.
    pub fn reconcile(&mut self, desired: &[MeshPeer], handshakes: &HashMap<String, u64>, now: u64) -> Reconciled {
        let mut out = Reconciled::default();
        let wanted: HashMap<i64, &MeshPeer> = desired.iter().map(|p| (p.peer_id, p)).collect();

        let mut gone: Vec<i64> = self.state.keys().filter(|id| !wanted.contains_key(id)).copied().collect();
        gone.sort_unstable();
        for id in gone {
            let st = self.state.remove(&id).expect("existe");
            out.actions.push(MeshAction::Remove { public_key: st.peer.public_key.as_str().to_owned() });
            out.events.push(format!("{} ya no está autorizado para ir directo", st.peer.name));
        }

        let mut ids: Vec<i64> = wanted.keys().copied().collect();
        ids.sort_unstable();
        for id in ids {
            let p = wanted[&id];
            let key = p.public_key.as_str().to_owned();
            let restart = match self.state.get(&id) {
                None => true,
                Some(st) => {
                    (st.mode == LinkMode::Relayed && now >= st.retry_at)
                        || st.peer.public_key != p.public_key
                        // Clave del par nueva o quitada: se aplica con un Probe. Si había enlace
                        // directo sigue en pie; el próximo rekey ya usa la clave nueva.
                        || st.peer.preshared_key != p.preshared_key
                }
            };
            if restart {
                if let Some(old) = self.state.get(&id) {
                    if old.peer.public_key != p.public_key {
                        out.actions.push(MeshAction::Remove { public_key: old.peer.public_key.as_str().to_owned() });
                    }
                }
                self.state.insert(id, PeerState { peer: p.clone(), mode: LinkMode::Trying, idx: 0, since: now, retry_at: 0 });
                out.actions.push(MeshAction::Probe { public_key: key.clone(), endpoint: p.endpoints[0], keepalive: p.keepalive, preshared_key: p.preshared_key.clone() });
                out.events.push(format!("probando enlace directo con {} en {}", p.name, p.endpoints[0]));
            }
            let st = self.state.get_mut(&id).expect("insertado");
            // Endpoints nuevos del servidor: si el índice quedó fuera, se reinicia la prueba.
            st.peer = p.clone();
            if st.idx >= p.endpoints.len() {
                st.idx = 0;
            }
            let hs = handshakes.get(&key).copied().unwrap_or(0);
            let fresh = hs > 0 && now.saturating_sub(hs) < HANDSHAKE_FRESH;
            match st.mode {
                LinkMode::Trying | LinkMode::Direct if fresh => {
                    if st.mode != LinkMode::Direct {
                        out.actions.push(MeshAction::Route { public_key: key.clone(), tunnel_ip: p.tunnel_ip });
                        out.events.push(format!("enlace DIRECTO con {}", p.name));
                    }
                    st.mode = LinkMode::Direct;
                }
                LinkMode::Direct => {
                    // Se perdió: el tráfico vuelve al hub y se prueba de nuevo.
                    st.mode = LinkMode::Trying;
                    st.idx = 0;
                    st.since = now;
                    out.actions.push(MeshAction::Probe { public_key: key.clone(), endpoint: p.endpoints[0], keepalive: p.keepalive, preshared_key: p.preshared_key.clone() });
                    out.events.push(format!("se perdió el enlace directo con {}; vuelve por el hub mientras prueba", p.name));
                }
                LinkMode::Trying if now.saturating_sub(st.since) > DIRECT_TIMEOUT => {
                    st.idx += 1;
                    if st.idx < p.endpoints.len() {
                        st.since = now;
                        let ep = p.endpoints[st.idx];
                        out.actions.push(MeshAction::Probe { public_key: key.clone(), endpoint: ep, keepalive: p.keepalive, preshared_key: p.preshared_key.clone() });
                        out.events.push(format!("probando enlace directo con {} en {ep}", p.name));
                    } else {
                        st.mode = LinkMode::Relayed;
                        st.retry_at = now + BACKOFF;
                        out.actions.push(MeshAction::Remove { public_key: key.clone() });
                        out.events.push(format!("sin camino directo a {}; sigue por el hub (reintento en {BACKOFF} s)", p.name));
                    }
                }
                _ => {}
            }
            match st.mode {
                LinkMode::Direct => out.direct.push(id),
                LinkMode::Relayed => out.relayed.push(id),
                LinkMode::Trying => {}
            }
        }
        out
    }

    /// Acciones para quitar todos los enlaces directos (por ejemplo, al apagar el mesh).
    pub fn clear(&mut self) -> Vec<MeshAction> {
        let mut keys: Vec<_> = self.state.drain().map(|(_, s)| s.peer.public_key.as_str().to_owned()).collect();
        keys.sort();
        keys.into_iter().map(|public_key| MeshAction::Remove { public_key }).collect()
    }

    /// Olvida el estado sin generar acciones (la interfaz se recreó y ya no tiene esos peers).
    pub fn forget(&mut self) {
        self.state.clear();
    }

    pub fn view(&self) -> Vec<MeshLinkView> {
        let mut v: Vec<MeshLinkView> = self
            .state
            .values()
            .map(|s| MeshLinkView {
                peer_id: s.peer.peer_id,
                name: s.peer.name.clone(),
                tunnel_ip: s.peer.tunnel_ip.to_string(),
                mode: s.mode,
                endpoint: (s.mode != LinkMode::Relayed).then(|| s.peer.endpoints.get(s.idx).map(|e| e.to_string())).flatten(),
            })
            .collect();
        v.sort_by(|a, b| a.name.cmp(&b.name).then(a.peer_id.cmp(&b.peer_id)));
        v
    }
}

/// Candidatos para `POST /mesh/candidates`: los de las placas de red y, al final, la dirección
/// pública del puerto de WireGuard que dio STUN (`srflx`), si no está repetida. Va última: el
/// hub ya pasa primero la dirección que él ve, que suele ser la misma.
pub fn with_srflx(mut host: Vec<String>, srflx: Option<SocketAddr>) -> Vec<String> {
    if let Some(a) = srflx.filter(|a| a.port() != 0 && !a.ip().is_unspecified() && !a.ip().is_loopback()) {
        let s = a.to_string();
        if !host.contains(&s) {
            host.truncate(7);
            host.push(s);
        }
    }
    host
}

/// Endpoints locales a reportar como candidatos: IPv4 de las placas de red, sin loopback,
/// link-local ni direcciones que caen dentro de las redes de la VPN.
pub fn local_candidates(local_ips: &[IpAddr], vpn_nets: &[ipnet::IpNet], port: u16) -> Vec<String> {
    let mut out: Vec<String> = local_ips
        .iter()
        .filter_map(|ip| match ip {
            IpAddr::V4(v4) => Some(*v4),
            IpAddr::V6(_) => None,
        })
        .filter(|ip| !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() && !ip.is_multicast())
        .filter(|ip| !vpn_nets.iter().any(|n| n.contains(&IpAddr::V4(*ip))))
        .map(|ip| format!("{ip}:{port}"))
        .collect();
    out.sort();
    out.dedup();
    out.truncate(8);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KA: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const KB: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";

    #[test]
    fn mesh_actions_cross_the_helper_validated() {
        let psk = WgKey::parse("k", KB).unwrap();
        let actions = [
            MeshAction::Probe { public_key: KA.into(), endpoint: "1.2.3.4:51821".parse().unwrap(), keepalive: 5, preshared_key: Some(psk) },
            MeshAction::Probe { public_key: KA.into(), endpoint: "[2001:db8::1]:51821".parse().unwrap(), keepalive: 5, preshared_key: None },
            MeshAction::Route { public_key: KA.into(), tunnel_ip: "100.169.0.9".parse().unwrap() },
            MeshAction::Remove { public_key: KA.into() },
        ];
        for a in actions {
            let wire = serde_json::to_string(&a.to_wire()).unwrap();
            let back = MeshAction::from_wire(&serde_json::from_str(&wire).unwrap()).unwrap();
            assert_eq!(back, a);
            assert!(!wire.contains(KB) || matches!(a, MeshAction::Probe { .. }));
        }
    }

    #[test]
    fn mesh_wire_rejects_bad_keys_and_values() {
        for bad in [
            json!({"op": "remove", "public_key": "not-a-key"}),
            json!({"op": "remove", "public_key": format!("{KA}\nPostUp = id")}),
            json!({"op": "route", "public_key": KA, "tunnel_ip": "100.169.0.0/16"}),
            json!({"op": "probe", "public_key": KA, "endpoint": "vpn.example.com:1", "keepalive": 5}),
            json!({"op": "probe", "public_key": KA, "endpoint": "1.2.3.4:5", "keepalive": 99999}),
            json!({"op": "probe", "public_key": KA, "endpoint": "1.2.3.4:5", "keepalive": 5, "preshared_key": "xx"}),
            json!({"op": "reboot"}),
        ] {
            let parsed: std::result::Result<WireMesh, _> = serde_json::from_value(bad.clone());
            let ok = parsed.ok().map(|w| MeshAction::from_wire(&w).is_ok()).unwrap_or(false);
            assert!(!ok, "aceptó {bad}");
        }
        // Surrounding whitespace is dropped, never passed on to `wg`.
        let w: WireMesh = serde_json::from_value(json!({"op": "remove", "public_key": format!(" {KA}\n")})).unwrap();
        assert_eq!(MeshAction::from_wire(&w).unwrap(), MeshAction::Remove { public_key: KA.into() });
    }

    fn plan(endpoints: &[&str]) -> Vec<MeshPeer> {
        MeshPlan::from_json(&json!({
            "enabled": true,
            "peers": [{"peer_id": 9, "name": "ana@empresa.local", "public_key": KA, "tunnel_ip": "100.169.0.9",
                       "endpoints": endpoints, "persistent_keepalive": 5}]
        }))
        .unwrap()
        .peers
    }

    const PSK: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn plan_with_psk(psk: Option<&str>) -> Vec<MeshPeer> {
        let mut p = json!({"peer_id": 9, "name": "ana", "public_key": KA, "tunnel_ip": "100.169.0.9",
                           "endpoints": ["203.0.113.5:40000"], "persistent_keepalive": 5});
        if let Some(k) = psk {
            p["preshared_key"] = k.into();
        }
        MeshPlan::from_json(&json!({"enabled": true, "peers": [p]})).unwrap().peers
    }

    fn probe_key(a: &MeshAction) -> Option<String> {
        match a {
            MeshAction::Probe { preshared_key, .. } => preshared_key.as_ref().map(|k| k.expose().to_owned()),
            _ => panic!("no es Probe: {a:?}"),
        }
    }

    #[test]
    fn pair_key_goes_in_the_probe() {
        let peers = plan_with_psk(Some(PSK));
        let r = Mesh::default().reconcile(&peers, &HashMap::new(), 1000);
        assert_eq!(probe_key(&r.actions[0]).as_deref(), Some(PSK));
    }

    #[test]
    fn invalid_pair_key_discards_the_peer() {
        let p = MeshPlan::from_json(&json!({"enabled": true, "peers": [
            {"peer_id": 1, "name": "x", "public_key": KA, "tunnel_ip": "100.169.0.2", "endpoints": ["1.2.3.4:5"],
             "preshared_key": "corta"}
        ]}))
        .unwrap();
        assert!(p.peers.is_empty() && p.warnings.len() == 1);
    }

    #[test]
    fn pair_key_change_restarts_the_link() {
        let mut m = Mesh::default();
        m.reconcile(&plan_with_psk(None), &HashMap::new(), 1000);
        m.reconcile(&plan_with_psk(None), &hs(KA, 1005), 1010); // directo
        // El otro extremo pasó a soportar claves: ambos re-prueban con la clave nueva.
        let r = m.reconcile(&plan_with_psk(Some(PSK)), &hs(KA, 1005), 1020);
        // Probe aplica la clave y la ruta directa sigue (la sesión vigente dura hasta el próximo
        // rekey de WireGuard, ≤ 2 min; desde ahí el handshake ya usa la clave nueva).
        assert_eq!(r.actions.len(), 2);
        assert_eq!(probe_key(&r.actions[0]).as_deref(), Some(PSK));
        assert!(matches!(r.actions[1], MeshAction::Route { .. }));
        // Y si deja de soportarlas (app vieja), la clave se quita.
        let r = m.reconcile(&plan_with_psk(None), &hs(KA, 1005), 1030);
        assert_eq!(probe_key(&r.actions[0]), None);
    }

    fn hs(key: &str, t: u64) -> HashMap<String, u64> {
        HashMap::from([(key.to_owned(), t)])
    }

    #[test]
    fn parses_and_discards_invalid_peers() {
        let p = MeshPlan::from_json(&json!({"enabled": true, "peers": [
            {"peer_id": 1, "name": "ok", "public_key": KA, "tunnel_ip": "100.169.0.2", "endpoints": ["1.2.3.4:51821", "basura", "10.0.0.2:0"]},
            {"peer_id": 2, "name": "sin endpoints", "public_key": KB, "tunnel_ip": "100.169.0.3", "endpoints": []},
            {"peer_id": 3, "name": "clave mala", "public_key": "x", "tunnel_ip": "100.169.0.4", "endpoints": ["1.2.3.4:1"]}
        ]}))
        .unwrap();
        assert_eq!(p.peers.len(), 1);
        assert_eq!(p.peers[0].endpoints, vec!["1.2.3.4:51821".parse::<SocketAddr>().unwrap()]);
        assert_eq!(p.warnings.len(), 2);
        assert!(!MeshPlan::from_json(&json!({"enabled": false})).unwrap().enabled);
        assert!(MeshPlan::from_json(&json!({})).is_err());
    }

    #[test]
    fn probe_then_direct_when_handshake_arrives() {
        let peers = plan(&["203.0.113.5:40000", "192.168.1.20:51821"]);
        let mut m = Mesh::default();
        let r = m.reconcile(&peers, &HashMap::new(), 1000);
        assert_eq!(
            r.actions,
            vec![MeshAction::Probe { public_key: KA.into(), endpoint: "203.0.113.5:40000".parse().unwrap(), keepalive: 5, preshared_key: None }]
        );
        assert!(r.direct.is_empty() && r.relayed.is_empty());

        let r = m.reconcile(&peers, &hs(KA, 1005), 1010);
        assert_eq!(r.actions, vec![MeshAction::Route { public_key: KA.into(), tunnel_ip: "100.169.0.9".parse().unwrap() }]);
        assert_eq!(r.direct, vec![9]);
        assert_eq!(m.view()[0].mode, LinkMode::Direct);

        // Sigue directo: no hay acciones nuevas.
        let r = m.reconcile(&peers, &hs(KA, 1100), 1120);
        assert!(r.actions.is_empty());
        assert_eq!(r.direct, vec![9]);
    }

    #[test]
    fn tries_next_endpoint_then_falls_back_to_hub_and_retries() {
        let peers = plan(&["203.0.113.5:40000", "192.168.1.20:51821"]);
        let mut m = Mesh::default();
        m.reconcile(&peers, &HashMap::new(), 0);
        let r = m.reconcile(&peers, &HashMap::new(), DIRECT_TIMEOUT + 1);
        assert!(matches!(&r.actions[0], MeshAction::Probe { endpoint, .. } if endpoint.to_string() == "192.168.1.20:51821"));

        let t = 2 * DIRECT_TIMEOUT + 3;
        let r = m.reconcile(&peers, &HashMap::new(), t);
        assert_eq!(r.actions, vec![MeshAction::Remove { public_key: KA.into() }]);
        assert_eq!(r.relayed, vec![9]);

        // Antes del backoff no hace nada; después vuelve a probar desde el primer endpoint.
        assert!(m.reconcile(&peers, &HashMap::new(), t + BACKOFF - 1).actions.is_empty());
        let r = m.reconcile(&peers, &HashMap::new(), t + BACKOFF);
        assert!(matches!(&r.actions[0], MeshAction::Probe { endpoint, .. } if endpoint.to_string() == "203.0.113.5:40000"));
    }

    #[test]
    fn lost_direct_link_goes_back_to_hub_while_probing() {
        let peers = plan(&["203.0.113.5:40000"]);
        let mut m = Mesh::default();
        m.reconcile(&peers, &HashMap::new(), 0);
        m.reconcile(&peers, &hs(KA, 1), 2);
        // El último handshake envejece: hay que sacar la ruta /32 (Probe deja AllowedIPs vacío).
        let r = m.reconcile(&peers, &hs(KA, 1), 1 + HANDSHAKE_FRESH + 5);
        assert!(matches!(r.actions[0], MeshAction::Probe { .. }));
        assert!(r.direct.is_empty());
    }

    #[test]
    fn removes_peers_no_longer_allowed_and_handles_key_change() {
        let peers = plan(&["203.0.113.5:40000"]);
        let mut m = Mesh::default();
        m.reconcile(&peers, &HashMap::new(), 0);
        let r = m.reconcile(&[], &HashMap::new(), 5);
        assert_eq!(r.actions, vec![MeshAction::Remove { public_key: KA.into() }]);
        assert!(m.view().is_empty());

        m.reconcile(&peers, &HashMap::new(), 10);
        let mut rotated = peers.clone();
        rotated[0].public_key = PublicKey::parse("k", KB).unwrap();
        let r = m.reconcile(&rotated, &HashMap::new(), 11);
        assert_eq!(r.actions[0], MeshAction::Remove { public_key: KA.into() });
        assert!(matches!(&r.actions[1], MeshAction::Probe { public_key, .. } if public_key == KB));
        assert_eq!(m.clear(), vec![MeshAction::Remove { public_key: KB.into() }]);
    }

    #[test]
    fn inbound_is_parsed_with_each_peer() {
        use crate::firewall::{Access, PortRange, Proto};
        let p = MeshPlan::from_json(&json!({"enabled": true, "peers": [
            {"peer_id": 1, "name": "a", "public_key": KA, "tunnel_ip": "100.169.0.2", "endpoints": ["1.2.3.4:5"],
             "inbound": {"all": false, "rules": [{"protocol": "tcp", "port_start": 22, "port_end": 22}]}},
            {"peer_id": 2, "name": "b", "public_key": KB, "tunnel_ip": "100.169.0.3", "endpoints": ["1.2.3.4:6"]}
        ]}))
        .unwrap();
        assert_eq!(p.peers[0].inbound, Access::Ports(vec![PortRange { protocol: Proto::Tcp, port_start: 22, port_end: 22 }]));
        assert_eq!(p.peers[1].inbound, Access::All, "sin inbound (servidor viejo): todo");
    }

    #[test]
    fn srflx_goes_last_and_only_once() {
        let host = vec!["192.168.1.20:51821".to_owned()];
        let pub_: SocketAddr = "203.0.113.7:51821".parse().unwrap();
        assert_eq!(with_srflx(host.clone(), Some(pub_)), vec!["192.168.1.20:51821", "203.0.113.7:51821"]);
        assert_eq!(with_srflx(host.clone(), None), host);
        assert_eq!(with_srflx(vec!["203.0.113.7:51821".into()], Some(pub_)), vec!["203.0.113.7:51821"]);
        // Máximo 8 (el servidor descarta el resto): el srflx reemplaza al último.
        let many: Vec<String> = (1..=8).map(|i| format!("10.0.0.{i}:51821")).collect();
        let out = with_srflx(many, Some(pub_));
        assert_eq!(out.len(), 8);
        assert_eq!(out[7], "203.0.113.7:51821");
    }

    #[test]
    fn local_candidates_skip_vpn_and_loopback() {
        let ips: Vec<IpAddr> = ["127.0.0.1", "192.168.1.20", "100.169.0.6", "169.254.3.3", "fe80::1", "10.0.0.5"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let vpn = vec!["100.169.0.0/16".parse().unwrap()];
        assert_eq!(local_candidates(&ips, &vpn, 51821), vec!["10.0.0.5:51821", "192.168.1.20:51821"]);
    }
}
