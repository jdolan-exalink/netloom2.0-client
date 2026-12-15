//! `netloom-helper`: the only NETLoom process that runs as root on Linux (systemd unit
//! `netloom-helper.service`). It listens on `/run/netloom/helper.sock` (0660, group `netloom`)
//! and drives WireGuard with wg-quick for the app, which runs as the user. Protocol and
//! validation: `netloom_core::tunnel::helper`.

#[cfg(target_os = "linux")]
fn main() {
    if let Err(e) = linux::run() {
        eprintln!("netloom-helper: {e}");
        std::process::exit(1);
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("netloom-helper solo existe en Linux");
    std::process::exit(1);
}

/// GID of `name` in an `/etc/group`-style text.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn gid_of(group_file: &str, name: &str) -> Option<u32> {
    group_file.lines().find_map(|line| {
        let mut f = line.split(':');
        (f.next()? == name).then(|| f.nth(1)?.parse().ok())?
    })
}

#[cfg(target_os = "linux")]
mod linux {
    use super::gid_of;
    use netloom_core::tunnel::helper::{Limits, Server, SOCKET};
    use netloom_core::tunnel::unix::WgQuickBackend;
    use netloom_core::tunnel::TunnelBackend;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;
    use std::sync::Arc;

    pub fn run() -> Result<(), String> {
        // SAFETY: geteuid has no preconditions and cannot fail.
        if unsafe { libc::geteuid() } != 0 {
            return Err("tiene que correr como root (lo arranca systemd: netloom-helper.service)".into());
        }
        let groups = std::fs::read_to_string("/etc/group").map_err(|e| format!("/etc/group: {e}"))?;
        let gid = gid_of(&groups, "netloom").ok_or("falta el grupo «netloom» (lo crea el paquete)")?;

        let socket = Path::new(SOCKET);
        let dir = socket.parent().expect("socket con carpeta");
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        let tunnel_dir = dir.join("tunnel"); // the .conf with the private key: root only
        std::fs::create_dir_all(&tunnel_dir).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&tunnel_dir, std::fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;

        let rt = tokio::runtime::Runtime::new().map_err(|e| e.to_string())?;
        rt.block_on(async move {
            let _ = std::fs::remove_file(socket); // left over by a previous run
            // Born 0600 (umask), then handed to the group: never connectable by others meanwhile.
            // SAFETY: umask only changes this process's file creation mask.
            unsafe { libc::umask(0o077) };
            let listener = tokio::net::UnixListener::bind(socket).map_err(|e| format!("{SOCKET}: {e}"))?;
            std::os::unix::fs::chown(socket, Some(0), Some(gid)).map_err(|e| format!("chown {SOCKET}: {e}"))?;
            std::fs::set_permissions(socket, std::fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;

            let backend: Arc<dyn TunnelBackend> = Arc::new(WgQuickBackend::new(tunnel_dir));
            let server = Arc::new(Server::new(backend, Limits::default()));
            eprintln!("netloom-helper escuchando en {SOCKET}");
            let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).map_err(|e| e.to_string())?;
            tokio::select! {
                _ = server.clone().serve(listener) => {}
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            // Stopping the service (or uninstalling) must not leave the tunnel and its routes up;
            // it waits for an operation in progress.
            server.shutdown().await;
            let _ = std::fs::remove_file(socket);
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::gid_of;

    #[test]
    fn finds_the_group_id() {
        let file = "root:x:0:\nnetloomx:x:7:\nnetloom:x:998:ana,juan\nsudo:x:27:ana\n";
        assert_eq!(gid_of(file, "netloom"), Some(998));
        assert_eq!(gid_of(file, "root"), Some(0));
        assert_eq!(gid_of(file, "missing"), None);
        assert_eq!(gid_of("netloom:x:abc:\n", "netloom"), None);
    }
}
