//! Linux y macOS (etapa 2): `wg-quick` con la config en una carpeta 0700 y archivo 0600.
//! Requiere privilegios de root; el plan es mover esto a un servicio privilegiado
//! pequeño (systemd / launchd) y que la UI corra como usuario normal.

use super::{now_unix, parse_dump_peers, parse_wg_dump, wg_set_args, write_psk_file, TunnelBackend, TunnelStats, INTERFACE};
use crate::mesh::MeshAction;
use std::collections::HashMap;
use std::sync::Mutex;
use crate::error::{Error, ErrorKind, Result};
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::time::Duration;
use tokio::process::Command;

pub struct WgQuickBackend {
    tunnel_dir: PathBuf,
    hub_key: Mutex<Option<String>>,
    /// Puede haber una tabla nftables del mesh (también una que quedó de una ejecución anterior).
    firewall_dirty: std::sync::atomic::AtomicBool,
}

impl WgQuickBackend {
    pub fn new(tunnel_dir: PathBuf) -> Self {
        Self { tunnel_dir, hub_key: Mutex::new(None), firewall_dirty: std::sync::atomic::AtomicBool::new(cfg!(target_os = "linux")) }
    }

    async fn table_exists(&self) -> bool {
        Self::run("nft", &["list", "table", "inet", crate::firewall::NFT_TABLE]).await.is_ok_and(|o| o.status.success())
    }

    /// `program` con `input` por stdin (para `nft -f -`).
    async fn run_with_input(program: &str, args: &[&str], input: &str) -> Result<std::process::Output> {
        use tokio::io::AsyncWriteExt;
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = cmd.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                Error::new(ErrorKind::Unsupported, format!("No se encontró '{program}'."))
            } else {
                e.into()
            }
        })?;
        if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(input.as_bytes()).await?;
        }
        tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
            .await
            .map_err(|_| Error::new(ErrorKind::Tunnel, format!("{program} no respondió")))?
            .map_err(Into::into)
    }

    async fn dump(&self) -> Option<String> {
        let iface = self.real_interface();
        match Self::run("wg", &["show", &iface, "dump"]).await {
            Ok(o) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).into_owned()),
            _ => None,
        }
    }

    fn conf_path(&self) -> PathBuf {
        self.tunnel_dir.join(format!("{INTERFACE}.conf"))
    }

    async fn run(program: &str, args: &[&str]) -> Result<std::process::Output> {
        let mut cmd = Command::new(program);
        cmd.args(args).kill_on_drop(true);
        tokio::time::timeout(Duration::from_secs(30), cmd.output())
            .await
            .map_err(|_| Error::new(ErrorKind::Tunnel, format!("{program} no respondió")))?
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Error::new(ErrorKind::Tunnel, format!("No se encontró '{program}'. Instalá wireguard-tools."))
                } else {
                    e.into()
                }
            })
    }

    /// En macOS `wg-quick` crea una interfaz `utunN` y guarda el nombre real aparte.
    fn real_interface(&self) -> String {
        if cfg!(target_os = "macos") {
            if let Ok(name) = std::fs::read_to_string(format!("/var/run/wireguard/{INTERFACE}.name")) {
                return name.trim().to_owned();
            }
        }
        INTERFACE.to_owned()
    }
}

#[async_trait]
impl TunnelBackend for WgQuickBackend {
    async fn up(&self, cfg: &TunnelConfig) -> Result<()> {
        self.down().await?;
        // wg-quick sets DNS through `resolvconf`, which stock Ubuntu/Debian with systemd-resolved
        // lack: then the tunnel goes up without the DNS line and it is set with resolvectl.
        let via_resolved = !cfg.dns.is_empty() && !on_path("resolvconf") && on_path("resolvectl");
        let conf_cfg = if via_resolved {
            TunnelConfig { dns: Vec::new(), dns_search: Vec::new(), ..cfg.clone() }
        } else {
            cfg.clone()
        };
        std::fs::create_dir_all(&self.tunnel_dir)?;
        std::fs::set_permissions(&self.tunnel_dir, std::fs::Permissions::from_mode(0o700))?;
        let path = self.conf_path();
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .open(&path)?;
            f.write_all(conf_cfg.to_conf().as_bytes())?;
        }
        let p = path.to_string_lossy().to_string();
        let out = Self::run("wg-quick", &["up", &p]).await?;
        if !out.status.success() {
            let _ = std::fs::remove_file(&path); // a failed `up` leaves nothing for the next `down`
            let err = String::from_utf8_lossy(&out.stderr);
            let kind = if err.contains("root") || err.contains("Operation not permitted") {
                ErrorKind::Permission
            } else {
                ErrorKind::Tunnel
            };
            return Err(Error::new(kind, format!("wg-quick up falló: {}", wg_quick_error(&err))));
        }
        if via_resolved {
            let iface = self.real_interface();
            for args in resolvectl_commands(&iface, &cfg.dns, &cfg.dns_search) {
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                let out = Self::run("resolvectl", &refs).await?;
                if !out.status.success() {
                    let err = String::from_utf8_lossy(&out.stderr).into_owned();
                    let _ = self.down().await;
                    return Err(Error::new(ErrorKind::Tunnel, format!("resolvectl falló: {}", wg_quick_error(&err))));
                }
            }
        }
        *self.hub_key.lock().unwrap() = Some(cfg.server_public_key.as_str().to_owned());
        Ok(())
    }

    async fn down(&self) -> Result<()> {
        let path = self.conf_path();
        if path.exists() {
            let p = path.to_string_lossy().to_string();
            let _ = Self::run("wg-quick", &["down", &p]).await;
            let _ = std::fs::remove_file(&path);
        }
        *self.hub_key.lock().unwrap() = None;
        // Las reglas se quitan recién con la interfaz abajo (nunca una interfaz sin su filtro).
        // Si la tabla no se pudo borrar y sigue ahí, queda marcada para el próximo `down`.
        if self.firewall_dirty.swap(false, std::sync::atomic::Ordering::SeqCst) && on_path("nft") {
            let deleted = Self::run("nft", &crate::firewall::nft_teardown_args()).await.is_ok_and(|o| o.status.success());
            if !deleted && self.table_exists().await {
                self.firewall_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
            }
        }
        Ok(())
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        let Some(dump) = self.dump().await else { return Ok(None) };
        let hub = self.hub_key.lock().unwrap().clone();
        Ok(parse_wg_dump(&dump, now_unix(), hub.as_deref()))
    }

    async fn peer_handshakes(&self) -> Result<HashMap<String, u64>> {
        let dump = self.dump().await.unwrap_or_default();
        Ok(parse_dump_peers(&dump).into_iter().map(|p| (p.public_key, p.latest_handshake)).collect())
    }

    async fn apply_mesh(&self, action: &MeshAction) -> Result<()> {
        let psk = match action {
            MeshAction::Probe { preshared_key, .. } => Some(write_psk_file(&self.tunnel_dir, preshared_key.as_ref())?),
            _ => None,
        };
        let psk_arg = psk.as_ref().map(|p| p.path().to_string_lossy().into_owned()).unwrap_or_default();
        let args = wg_set_args(&self.real_interface(), action, &psk_arg);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = Self::run("wg", &refs).await?;
        drop(psk); // wg ya la leyó; en los caminos de error se borra igual al salir
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(Error::new(ErrorKind::Tunnel, format!("wg set falló: {}", err.lines().last().unwrap_or(""))));
        }
        Ok(())
    }

    /// Linux: una tabla nftables propia, cargada de una vez (`nft -f -` es atómico). macOS: no
    /// hay (pf queda pendiente), así que el equipo no dice que filtra.
    async fn apply_inbound(&self, rules: &[crate::firewall::InboundRule]) -> Result<()> {
        if !cfg!(target_os = "linux") || !on_path("nft") {
            return Err(Error::new(ErrorKind::Unsupported, "Sin nftables: las reglas del mesh no se pueden aplicar en el equipo."));
        }
        self.firewall_dirty.store(true, std::sync::atomic::Ordering::SeqCst);
        let script = crate::firewall::nft_script(&self.real_interface(), rules);
        let out = Self::run_with_input("nft", &["-f", "-"], &script).await?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(Error::new(ErrorKind::Tunnel, format!("nft falló: {}", err.lines().next().unwrap_or(""))));
        }
        Ok(())
    }

    async fn inbound_present(&self) -> Result<bool> {
        if !cfg!(target_os = "linux") || !on_path("nft") {
            return Err(Error::new(ErrorKind::Unsupported, "Sin nftables."));
        }
        Ok(self.table_exists().await)
    }

    fn describe(&self) -> String {
        "wg-quick".into()
    }
}

fn on_path(program: &str) -> bool {
    std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).any(|d| d.join(program).is_file()))
        .unwrap_or(false)
        || ["/usr/sbin", "/sbin"].iter().any(|d| std::path::Path::new(d).join(program).is_file())
}

/// systemd-resolved: the tunnel's DNS answers every name ("~."), plus the search domains.
pub(crate) fn resolvectl_commands(iface: &str, dns: &[std::net::IpAddr], search: &[String]) -> Vec<Vec<String>> {
    let mut set_dns = vec!["dns".to_owned(), iface.to_owned()];
    set_dns.extend(dns.iter().map(ToString::to_string));
    let mut domains = vec!["domain".to_owned(), iface.to_owned(), "~.".to_owned()];
    domains.extend(search.iter().cloned());
    vec![set_dns, domains, vec!["default-route".to_owned(), iface.to_owned(), "true".to_owned()]]
}

/// The line of a wg-quick failure that says what went wrong (not the rollback that follows).
pub(crate) fn wg_quick_error(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let telling = ["not found", "rror", "denied", "No such", "Invalid", "invalid", "failed", "Cannot"];
    lines
        .iter()
        .find(|l| !l.starts_with("[#]") && telling.iter().any(|t| l.contains(t)))
        .or_else(|| lines.iter().rev().find(|l| !l.starts_with("[#]")))
        .or(lines.last())
        .map(|l| l.to_string())
        .unwrap_or_else(|| "sin detalle".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolved_gets_the_tunnel_dns_for_every_name() {
        let dns = ["10.0.0.53".parse().unwrap(), "fd00::53".parse().unwrap()];
        let cmds = resolvectl_commands("netloom0", &dns, &["empresa.local".to_owned()]);
        assert_eq!(
            cmds,
            vec![
                vec!["dns", "netloom0", "10.0.0.53", "fd00::53"],
                // "~." routes every query here, like wg-quick's exclusive resolvconf; plus the search domains.
                vec!["domain", "netloom0", "~.", "empresa.local"],
                vec!["default-route", "netloom0", "true"],
            ]
        );
    }

    #[test]
    fn the_useful_line_of_a_wg_quick_failure() {
        let stderr = "[#] ip link add netloom0 type wireguard\n[#] wg setconf netloom0 /dev/fd/63\n\
                      /usr/bin/wg-quick: line 32: resolvconf: command not found\n[#] ip link delete dev netloom0\n";
        assert_eq!(wg_quick_error(stderr), "/usr/bin/wg-quick: line 32: resolvconf: command not found");
        assert_eq!(wg_quick_error("[#] a\nsomething odd\n"), "something odd");
        assert_eq!(wg_quick_error(""), "sin detalle");
    }
}
