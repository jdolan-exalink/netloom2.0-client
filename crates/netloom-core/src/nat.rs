//! NAT traversal del lado del equipo: STUN ([`crate::stun`]) y relay TLS ([`crate::relay`]).
//!
//! El controlador habla con esto a través de [`NatTraversal`], así los tests usan uno falso y
//! la app el del sistema ([`SystemNat`]).

use crate::error::{Error, ErrorKind, Result};
use crate::profile::TlsMode;
use crate::relay::{RelayProxy, TlsDialer};
use crate::secret::Secret;
use crate::stun::StunReport;
use async_trait::async_trait;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Lo que hace falta para abrir el relay del hub.
#[derive(Debug, Clone)]
pub struct RelayRequest {
    /// Host de la API (el relay corre en el mismo servidor y usa su certificado): SNI y
    /// verificación. No se resuelve al conectar.
    pub host: String,
    /// Direcciones del relay, resueltas antes de levantar el túnel ([`NatTraversal::resolve`]).
    pub addrs: Vec<SocketAddr>,
    /// `ListenPort` del túnel: el único origen que acepta el proxy local.
    pub wg_port: u16,
    pub tls: TlsMode,
    /// Solo si el servidor acepta el id en el saludo (`relay_peer`).
    pub peer_id: Option<i64>,
}

/// El relay en marcha.
pub struct RelayHandle {
    /// Adónde apuntar el peer del hub.
    pub local: SocketAddr,
    /// `ListenPort` que tiene que usar el túnel (el proxy solo le habla a ese puerto).
    pub wg_port: u16,
    /// IPs del relay (exactamente las que usa el proxy): si caen dentro de los AllowedIPs
    /// (túnel completo), se excluyen, porque la conexión TLS no puede ir por el mismo túnel
    /// que transporta.
    pub remote_ips: Vec<IpAddr>,
    /// Lo que mantiene vivo el proxy (al soltarlo, se corta).
    pub guard: Box<dyn Send + Sync>,
}

#[async_trait]
pub trait NatTraversal: Send + Sync {
    /// Resuelve el host del relay. Se llama antes de levantar el túnel: después, con el DNS
    /// adentro del túnel o el túnel caído, puede no andar.
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(ip, port)]);
        }
        let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| Error::new(ErrorKind::Network, format!("No se pudo resolver {host}: {e}")))?
            .collect();
        if addrs.is_empty() {
            return Err(Error::new(ErrorKind::Network, format!("{host} no tiene direcciones")));
        }
        Ok(addrs)
    }
    /// STUN contra `host:port` (y `port + 1`). `local_port`: el puerto de WireGuard si está libre.
    async fn stun(&self, host: &str, port: u16, local_port: Option<u16>) -> StunReport;
    /// Levanta el proxy local del relay. `token`: el access token vigente.
    async fn start_relay(&self, req: RelayRequest, token: watch::Receiver<Secret>) -> Result<RelayHandle>;
}

/// STUN y relay de verdad.
pub struct SystemNat {
    /// Espera por cada puerto STUN.
    pub stun_wait: Duration,
}

impl Default for SystemNat {
    fn default() -> Self {
        Self { stun_wait: Duration::from_millis(1500) }
    }
}

#[async_trait]
impl NatTraversal for SystemNat {
    async fn stun(&self, host: &str, port: u16, local_port: Option<u16>) -> StunReport {
        crate::stun::check(host, port, local_port, self.stun_wait).await
    }

    async fn start_relay(&self, req: RelayRequest, token: watch::Receiver<Secret>) -> Result<RelayHandle> {
        let config = crate::api::tls_config(&req.tls)?;
        let mut remote_ips: Vec<IpAddr> = req.addrs.iter().map(|a| a.ip()).collect();
        remote_ips.dedup();
        let dialer = TlsDialer { addrs: req.addrs.clone(), server_name: req.host.clone(), config: Arc::new(config) };
        let proxy: RelayProxy = crate::relay::start(Arc::new(dialer), token, req.peer_id, req.wg_port).await?;
        Ok(RelayHandle { local: proxy.local_addr(), wg_port: req.wg_port, remote_ips, guard: Box::new(proxy) })
    }
}

/// Sin STUN ni relay (Android por ahora, o para desactivarlo): el comportamiento de antes.
pub struct NoNat;

#[async_trait]
impl NatTraversal for NoNat {
    async fn stun(&self, _host: &str, _port: u16, _local_port: Option<u16>) -> StunReport {
        StunReport::default()
    }
    async fn start_relay(&self, _req: RelayRequest, _token: watch::Receiver<Secret>) -> Result<RelayHandle> {
        Err(Error::new(ErrorKind::Unsupported, "Sin relay en este equipo."))
    }
}

/// Host de la URL del nodo (sin esquema, puerto ni corchetes de IPv6).
pub fn api_host(base_url: &str) -> Option<String> {
    let u = url::Url::parse(base_url).ok()?;
    match u.host()? {
        url::Host::Domain(d) => Some(d.to_owned()),
        url::Host::Ipv4(ip) => Some(ip.to_string()),
        url::Host::Ipv6(ip) => Some(ip.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_of_the_node_url() {
        assert_eq!(api_host("https://vpn.example.com:7772").as_deref(), Some("vpn.example.com"));
        assert_eq!(api_host("https://[2001:db8::1]:7772/").as_deref(), Some("2001:db8::1"));
        assert_eq!(api_host("http://10.0.0.1").as_deref(), Some("10.0.0.1"));
        assert_eq!(api_host("basura"), None);
    }
}
