//! Tests against the installed service. They share one real tunnel: run them with
//! `-- --ignored --test-threads=1`, or one brings it down while another is measuring it.
//! Against the installed service (Linux CI, after `apt install ./netloom*.deb`), as a user in
//! the `netloom` group: `cargo test -p netloom-core --test helper_live -- --ignored`.
#![cfg(target_os = "linux")]

use base64::Engine as _;
use netloom_core::mesh::MeshAction;
use netloom_core::tunnel::helper::{HelperBackend, SOCKET};
use netloom_core::tunnel::{TunnelBackend, INTERFACE};
use netloom_core::wgconf::ServerConfig;
use serde_json::json;
use std::io::{BufRead, Write};
use std::process::Command;

fn key() -> String {
    let mut b = [0u8; 32];
    b[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    b[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
    base64::engine::general_purpose::STANDARD.encode(b)
}

fn ip_addr() -> String {
    let out = Command::new("ip").args(["-o", "addr", "show", "dev", INTERFACE]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
#[ignore = "needs the installed netloom-helper service"]
async fn the_installed_service_brings_a_real_tunnel_up_and_down() {
    assert!(std::fs::metadata("/proc/self").map(|m| std::os::unix::fs::MetadataExt::uid(&m) != 0).unwrap(), "run it as a normal user");
    let helper = HelperBackend::new(SOCKET.into());
    let cfg = ServerConfig::from_json(&json!({
        "peer": {"private_key": key(), "address": "10.123.0.2/32", "persistent_keepalive": 0},
        "server": {"public_key": key(), "endpoint": "127.0.0.1:51999"},
        "interface": {"allowed_ips": ["10.123.0.0/24"]},
    }))
    .unwrap()
    .tunnel;

    helper.up(&cfg).await.expect("up");
    assert!(ip_addr().contains("10.123.0.2/32"), "interface: {}", ip_addr());
    assert!(helper.stats().await.unwrap().is_some());

    let peer = key();
    helper
        .apply_mesh(&MeshAction::Probe { public_key: peer.clone(), endpoint: "127.0.0.1:51998".parse().unwrap(), keepalive: 0, preshared_key: None })
        .await
        .expect("mesh probe");
    assert!(helper.peer_handshakes().await.unwrap().contains_key(&peer));
    helper.apply_mesh(&MeshAction::Route { public_key: peer.clone(), tunnel_ip: "10.123.0.9".parse().unwrap() }).await.unwrap();
    helper.apply_mesh(&MeshAction::Remove { public_key: peer.clone() }).await.unwrap();
    assert!(!helper.peer_handshakes().await.unwrap().contains_key(&peer));

    helper.down().await.expect("down");
    assert!(helper.stats().await.unwrap().is_none());
    assert!(ip_addr().is_empty(), "the interface is still there");
}

#[tokio::test]
#[ignore = "needs the installed netloom-helper service and resolvconf or systemd-resolved"]
async fn the_tunnel_dns_is_set_up() {
    let helper = HelperBackend::new(SOCKET.into());
    let cfg = ServerConfig::from_json(&json!({
        "peer": {"private_key": key(), "address": "10.123.0.2/32", "dns": ["10.123.0.53", "empresa.local"]},
        "server": {"public_key": key(), "endpoint": "127.0.0.1:51999"},
        "interface": {"allowed_ips": ["10.123.0.0/24"]},
    }))
    .unwrap()
    .tunnel;
    let up = helper.up(&cfg).await;
    let status = Command::new("resolvectl").args(["dns", INTERFACE]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    helper.down().await.unwrap();
    up.expect("up with DNS");
    if let Ok(s) = status {
        assert!(s.contains("10.123.0.53"), "resolvectl: {s}");
    }
}

#[test]
#[ignore = "needs the installed netloom-helper service"]
fn a_forged_config_does_not_run_anything_as_root() {
    // Not /tmp: the service has PrivateTmp, so a file there would be invisible to this test.
    let marker = std::path::Path::new("/run/netloom-helper-pwned");
    let mut w = ServerConfig::from_json(&json!({
        "peer": {"private_key": key(), "address": "10.123.0.2/32", "dns": ["10.0.0.53"]},
        "server": {"public_key": key(), "endpoint": "127.0.0.1:51999"},
    }))
    .unwrap()
    .tunnel
    .to_wire();
    w.dns_search.push(format!("x\nPostUp = touch {}", marker.display()));
    let mut s = std::os::unix::net::UnixStream::connect(SOCKET).unwrap();
    writeln!(s, "{}", json!({"op": "up", "config": w})).unwrap();
    let mut reply = String::new();
    std::io::BufReader::new(&s).read_line(&mut reply).unwrap();
    assert!(reply.contains("invalid_config"), "{reply}");
    assert!(!marker.exists());
}
