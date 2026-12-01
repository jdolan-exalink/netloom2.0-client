//! Política de rutas local: full/split tunnel, override de AllowedIPs y
//! exclusión de la LAN donde vive el equipo (para no romper la conectividad local).

use crate::error::{Error, ErrorKind, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingPolicy {
    /// Todo el tráfico por el túnel (0.0.0.0/0 y ::/0).
    pub full_tunnel: bool,
    /// Si no está vacío, reemplaza los AllowedIPs del servidor.
    pub allowed_ips_override: Vec<IpNet>,
    /// Redes a excluir siempre del túnel.
    pub lan_exclude: Vec<IpNet>,
    /// Excluir automáticamente las redes del servidor que contienen una IP local.
    pub auto_lan_exclude: bool,
}

impl RoutingPolicy {
    pub fn split_default() -> Self {
        Self { auto_lan_exclude: true, ..Self::default() }
    }
}

/// Resultado de aplicar la política, con explicación para el log y la UI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutePlan {
    pub allowed_ips: Vec<IpNet>,
    pub excluded: Vec<IpNet>,
    pub notes: Vec<String>,
}

fn default_routes() -> [IpNet; 2] {
    ["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]
}

/// Calcula los AllowedIPs finales.
///
/// - `full_tunnel`: 0.0.0.0/0 y ::/0, sin exclusiones automáticas.
/// - Si no, usa el override o lo que mandó el servidor, quitando rutas por defecto
///   (el modo completo tiene que ser una decisión explícita del usuario).
/// - Luego resta la LAN manual y, si corresponde, las redes que contienen una IP local.
pub fn plan_routes(
    server_allowed: &[IpNet],
    policy: &RoutingPolicy,
    local_ips: &[IpAddr],
    tunnel_ip: Option<IpAddr>,
) -> Result<RoutePlan> {
    let mut notes = Vec::new();

    if policy.full_tunnel {
        let mut allowed = default_routes().to_vec();
        let excluded = policy.lan_exclude.clone();
        for exc in &excluded {
            allowed = subtract(&allowed, exc);
        }
        if !excluded.is_empty() {
            notes.push("Túnel completo con exclusiones manuales de LAN.".into());
        }
        return Ok(RoutePlan { allowed_ips: allowed, excluded, notes });
    }

    let base: Vec<IpNet> = if policy.allowed_ips_override.is_empty() {
        server_allowed.to_vec()
    } else {
        notes.push("AllowedIPs reemplazados por el override del nodo.".into());
        policy.allowed_ips_override.clone()
    };

    let defaults = default_routes();
    let mut allowed: Vec<IpNet> = base.iter().copied().filter(|n| !defaults.contains(n)).collect();
    if allowed.len() != base.len() {
        notes.push("Se quitaron rutas por defecto: activá 'Túnel completo' para enviar todo el tráfico.".into());
    }

    let mut excluded: Vec<IpNet> = policy.lan_exclude.clone();
    if policy.auto_lan_exclude {
        for net in &allowed {
            let hit = local_ips
                .iter()
                .any(|ip| Some(*ip) != tunnel_ip && !ip.is_loopback() && net.contains(ip));
            if hit && !excluded.contains(net) {
                notes.push(format!("{net} contiene una IP local: se excluye para no cortar la LAN."));
                excluded.push(*net);
            }
        }
    }

    for exc in &excluded {
        allowed = subtract(&allowed, exc);
    }
    allowed.sort_by_key(|n| (n.addr().is_ipv6(), n.network(), n.prefix_len()));
    allowed.dedup();

    if allowed.is_empty() {
        return Err(Error::new(
            ErrorKind::InvalidConfig,
            "Después de excluir la LAN local no queda ninguna ruta para el túnel.",
        ));
    }
    Ok(RoutePlan { allowed_ips: allowed, excluded, notes })
}

/// Resta `exc` de cada red de `nets`, partiendo en subredes cuando hace falta.
pub fn subtract(nets: &[IpNet], exc: &IpNet) -> Vec<IpNet> {
    let mut out = Vec::new();
    for net in nets {
        exclude_one(*net, exc, &mut out);
    }
    out
}

fn exclude_one(net: IpNet, exc: &IpNet, out: &mut Vec<IpNet>) {
    let same_family = net.addr().is_ipv4() == exc.addr().is_ipv4();
    if !same_family || (!net.contains(exc) && !exc.contains(&net)) {
        out.push(net); // sin solapamiento
        return;
    }
    if exc.contains(&net) {
        return; // totalmente cubierta: desaparece
    }
    // `net` contiene a `exc`: partir en dos mitades y seguir.
    if let Ok(halves) = net.subnets(net.prefix_len() + 1) {
        for half in halves {
            exclude_one(half, exc, out);
        }
    }
}

/// IPs de las interfaces locales (multiplataforma).
pub fn local_ips() -> Vec<IpAddr> {
    if_addrs::get_if_addrs()
        .map(|ifs| ifs.into_iter().map(|i| i.ip()).filter(|ip| !ip.is_loopback()).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(s: &str) -> Vec<IpNet> {
        s.split(',').map(|x| x.trim().parse().unwrap()).collect()
    }

    #[test]
    fn subtract_splits_network() {
        let r = subtract(&nets("10.0.0.0/8"), &"10.1.1.0/24".parse().unwrap());
        assert!(!r.iter().any(|n| n.contains(&"10.1.1.5".parse::<IpAddr>().unwrap())));
        assert!(r.iter().any(|n| n.contains(&"10.1.2.5".parse::<IpAddr>().unwrap())));
        assert!(r.iter().any(|n| n.contains(&"10.200.0.1".parse::<IpAddr>().unwrap())));
    }

    #[test]
    fn subtract_removes_fully_covered() {
        let r = subtract(&nets("10.1.1.0/24, 100.79.0.0/16"), &"10.0.0.0/8".parse().unwrap());
        assert_eq!(r, nets("100.79.0.0/16"));
    }

    #[test]
    fn auto_lan_exclusion_uses_local_ip() {
        let server = nets("10.1.1.0/24, 100.79.0.0/16, 172.17.0.0/24");
        let p = plan_routes(&server, &RoutingPolicy::split_default(), &["10.1.1.50".parse().unwrap()], None).unwrap();
        assert_eq!(p.allowed_ips, nets("100.79.0.0/16, 172.17.0.0/24"));
        assert_eq!(p.excluded, nets("10.1.1.0/24"));
    }

    #[test]
    fn tunnel_ip_does_not_trigger_exclusion() {
        let server = nets("100.79.0.0/16");
        let tip: IpAddr = "100.79.0.6".parse().unwrap();
        let p = plan_routes(&server, &RoutingPolicy::split_default(), &[tip], Some(tip)).unwrap();
        assert_eq!(p.allowed_ips, server);
    }

    #[test]
    fn default_routes_require_full_tunnel() {
        let server = nets("0.0.0.0/0, ::/0, 100.79.0.0/16");
        let p = plan_routes(&server, &RoutingPolicy::default(), &[], None).unwrap();
        assert_eq!(p.allowed_ips, nets("100.79.0.0/16"));

        let full = RoutingPolicy { full_tunnel: true, ..Default::default() };
        let p = plan_routes(&server, &full, &[], None).unwrap();
        assert_eq!(p.allowed_ips, nets("0.0.0.0/0, ::/0"));
    }

    #[test]
    fn override_replaces_server_list() {
        let policy = RoutingPolicy { allowed_ips_override: nets("192.168.50.0/24"), ..Default::default() };
        let p = plan_routes(&nets("100.79.0.0/16"), &policy, &[], None).unwrap();
        assert_eq!(p.allowed_ips, nets("192.168.50.0/24"));
    }

    #[test]
    fn empty_result_is_an_error() {
        let policy = RoutingPolicy { lan_exclude: nets("10.0.0.0/8"), ..Default::default() };
        let e = plan_routes(&nets("10.1.0.0/16"), &policy, &[], None).unwrap_err();
        assert_eq!(e.kind, ErrorKind::InvalidConfig);
    }
}
