//! Backend simulado: tests, vista previa de la UI y desarrollo sin privilegios.

use super::{TunnelBackend, TunnelStats};
use crate::error::{Error, ErrorKind, Result};
use crate::firewall::InboundRule;
use crate::mesh::MeshAction;
use std::collections::HashMap;
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use std::sync::Mutex;
use tokio::time::Instant;

#[derive(Debug, Default)]
struct State {
    up_since: Option<Instant>,
    conf: Option<String>,
    up_calls: u32,
    /// Peers directos del mesh: clave → (endpoint, con ruta /32).
    mesh: HashMap<String, (String, bool)>,
    /// Reglas `inbound` aplicadas (firewall local); `None`: sin tabla.
    inbound: Option<Vec<InboundRule>>,
}

/// Simula WireGuard: el handshake llega `handshake_after` después de `up`.
#[derive(Debug)]
pub struct MockBackend {
    state: Mutex<State>,
    pub handshake_after: Mutex<Option<std::time::Duration>>,
    pub fail_up: Mutex<bool>,
    dropped: Mutex<bool>,
    /// Claves de peers del mesh que "responden" el handshake (simula NAT atravesable).
    pub mesh_reachable: Mutex<Vec<String>>,
    pub mesh_log: Mutex<Vec<MeshAction>>,
    /// La red bloquea UDP: solo hay handshake si el hub apunta al relay local (127.0.0.1).
    pub udp_blocked: Mutex<bool>,
    /// El firewall local no se puede aplicar (sin nft, helper viejo, firewall apagado).
    pub fail_inbound: Mutex<bool>,
    /// Cuántas veces se aplicaron reglas `inbound`.
    pub inbound_calls: Mutex<u32>,
    /// Lo que pasó, en orden, entre reglas y enlaces del mesh: `rules [ips]`, `probe k`,
    /// `route k`, `remove k`. Para probar «reglas antes que enlaces» y al revés.
    pub ops: Mutex<Vec<String>>,
    /// Aplicar reglas otra vez falla (después de que alguien las borró por fuera).
    pub fail_reapply: Mutex<bool>,
}

impl Default for MockBackend {
    fn default() -> Self {
        Self {
            state: Mutex::default(),
            handshake_after: Mutex::new(Some(std::time::Duration::from_secs(1))),
            fail_up: Mutex::new(false),
            dropped: Mutex::new(false),
            mesh_reachable: Mutex::default(),
            mesh_log: Mutex::default(),
            udp_blocked: Mutex::new(false),
            fail_inbound: Mutex::new(false),
            inbound_calls: Mutex::new(0),
            ops: Mutex::default(),
            fail_reapply: Mutex::new(false),
        }
    }
}

impl MockBackend {
    pub fn is_up(&self) -> bool {
        self.state.lock().unwrap().up_since.is_some()
    }
    pub fn conf(&self) -> Option<String> {
        self.state.lock().unwrap().conf.clone()
    }
    pub fn up_calls(&self) -> u32 {
        self.state.lock().unwrap().up_calls
    }
    /// Simula que el servidor deja de responder después de haber conectado.
    pub fn drop_link(&self) {
        *self.dropped.lock().unwrap() = true;
    }
    /// El servidor nunca responde el handshake.
    pub fn never_handshake(&self) {
        *self.handshake_after.lock().unwrap() = None;
    }
    /// Peers directos presentes y si tienen la ruta /32 (tráfico directo).
    pub fn mesh_peers(&self) -> HashMap<String, (String, bool)> {
        self.state.lock().unwrap().mesh.clone()
    }
    pub fn restore_link(&self) {
        *self.dropped.lock().unwrap() = false;
    }
    /// Reglas `inbound` vigentes.
    pub fn inbound(&self) -> Option<Vec<InboundRule>> {
        self.state.lock().unwrap().inbound.clone()
    }
    /// Alguien borra la tabla/las reglas por fuera (`nft flush ruleset`, otra herramienta).
    pub fn clear_inbound_externally(&self) {
        self.state.lock().unwrap().inbound = None;
    }
    pub fn ops(&self) -> Vec<String> {
        self.ops.lock().unwrap().clone()
    }
}

#[async_trait]
impl TunnelBackend for MockBackend {
    async fn up(&self, cfg: &TunnelConfig) -> Result<()> {
        if *self.fail_up.lock().unwrap() {
            return Err(Error::new(ErrorKind::Tunnel, "fallo simulado"));
        }
        let mut s = self.state.lock().unwrap();
        s.up_since = Some(Instant::now());
        s.conf = Some(cfg.to_conf());
        s.up_calls += 1;
        s.mesh.clear();
        s.inbound = None; // como los backends reales: `up` baja todo primero
        Ok(())
    }

    async fn down(&self) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        s.up_since = None;
        s.conf = None;
        s.mesh.clear();
        s.inbound = None;
        Ok(())
    }

    async fn apply_inbound(&self, rules: &[InboundRule]) -> Result<()> {
        *self.inbound_calls.lock().unwrap() += 1;
        if *self.fail_inbound.lock().unwrap() || *self.fail_reapply.lock().unwrap() {
            return Err(Error::new(ErrorKind::Unsupported, "sin firewall (simulado)"));
        }
        let rules = crate::firewall::normalize(rules.to_vec());
        let ips: Vec<String> = rules.iter().map(|r| r.tunnel_ip.to_string()).collect();
        self.ops.lock().unwrap().push(format!("rules [{}]", ips.join(",")));
        self.state.lock().unwrap().inbound = Some(rules);
        Ok(())
    }

    async fn inbound_present(&self) -> Result<bool> {
        if *self.fail_inbound.lock().unwrap() {
            return Err(Error::new(ErrorKind::Unsupported, "sin firewall (simulado)"));
        }
        Ok(self.state.lock().unwrap().inbound.is_some())
    }

    async fn peer_handshakes(&self) -> Result<HashMap<String, u64>> {
        let s = self.state.lock().unwrap();
        let reachable = self.mesh_reachable.lock().unwrap();
        let now = super::now_unix();
        Ok(s.mesh.keys().map(|k| (k.clone(), if reachable.contains(k) { now } else { 0 })).collect())
    }

    async fn apply_mesh(&self, action: &MeshAction) -> Result<()> {
        let mut s = self.state.lock().unwrap();
        if s.up_since.is_none() {
            return Err(Error::new(ErrorKind::Tunnel, "túnel abajo"));
        }
        match action {
            MeshAction::Probe { public_key, endpoint, .. } => {
                s.mesh.insert(public_key.clone(), (endpoint.to_string(), false));
            }
            MeshAction::Route { public_key, .. } => {
                if let Some(e) = s.mesh.get_mut(public_key) {
                    e.1 = true;
                }
            }
            MeshAction::Remove { public_key } => {
                s.mesh.remove(public_key);
            }
        }
        self.mesh_log.lock().unwrap().push(action.clone());
        let op = match action {
            MeshAction::Probe { public_key, .. } => format!("probe {public_key}"),
            MeshAction::Route { public_key, .. } => format!("route {public_key}"),
            MeshAction::Remove { public_key } => format!("remove {public_key}"),
        };
        self.ops.lock().unwrap().push(op);
        Ok(())
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        let s = self.state.lock().unwrap();
        let Some(since) = s.up_since else { return Ok(None) };
        let elapsed = since.elapsed();
        let via_relay = s.conf.as_deref().is_some_and(|c| c.contains("Endpoint = 127.0.0.1:"));
        let hs = if *self.udp_blocked.lock().unwrap() && !via_relay {
            None
        } else if *self.dropped.lock().unwrap() {
            // Sin respuesta del servidor: el último handshake envejece sin parar.
            Some(elapsed.as_secs() + 1_000)
        } else {
            match *self.handshake_after.lock().unwrap() {
                Some(after) if elapsed >= after => Some((elapsed - after).as_secs() % 120),
                _ => None,
            }
        };
        let kb = elapsed.as_secs() * 37_000;
        Ok(Some(TunnelStats { rx_bytes: kb * 3, tx_bytes: kb, last_handshake_secs: hs }))
    }

    fn describe(&self) -> String {
        "simulado".into()
    }
}
