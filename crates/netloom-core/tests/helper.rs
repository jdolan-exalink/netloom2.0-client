//! The Linux helper protocol over a real Unix socket, with the mock tunnel behind it.
#![cfg(unix)]

use netloom_core::error::ErrorKind;
use netloom_core::mesh::MeshAction;
use netloom_core::tunnel::helper::{serve, HelperBackend};
use netloom_core::tunnel::mock::MockBackend;
use netloom_core::tunnel::TunnelBackend;
use netloom_core::wgconf::{ServerConfig, TunnelConfig, WgKey};
use serde_json::json;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};

const K1: &str = "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
const K2: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
const K3: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

fn tunnel() -> TunnelConfig {
    ServerConfig::from_json(&json!({
        "peer": {"private_key": K1, "address": "100.79.0.6/32", "dns": ["10.0.0.53", "empresa.local"]},
        "server": {"public_key": K2, "endpoint": "vpn.example.com:51820"},
        "interface": {"allowed_ips": ["100.79.0.0/16"]},
    }))
    .unwrap()
    .tunnel
}

struct Harness {
    _dir: tempfile::TempDir,
    socket: std::path::PathBuf,
    mock: Arc<MockBackend>,
}

fn start() -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("helper.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mock = Arc::new(MockBackend::default());
    let backend: Arc<dyn TunnelBackend> = mock.clone();
    tokio::spawn(serve(listener, backend));
    Harness { _dir: dir, socket, mock }
}

#[tokio::test]
async fn the_app_drives_the_tunnel_through_the_helper() {
    let h = start();
    let helper = HelperBackend::new(h.socket.clone());
    helper.up(&tunnel()).await.unwrap();
    assert!(h.mock.is_up());
    assert_eq!(h.mock.conf().unwrap(), tunnel().to_conf(), "the helper renders exactly the app's config");
    assert!(helper.stats().await.unwrap().is_some());

    let probe = MeshAction::Probe {
        public_key: K3.into(),
        endpoint: "1.2.3.4:51821".parse().unwrap(),
        keepalive: 5,
        preshared_key: Some(WgKey::parse("k", K1).unwrap()),
    };
    helper.apply_mesh(&probe).await.unwrap();
    assert_eq!(h.mock.mesh_log.lock().unwrap().last(), Some(&probe));
    helper.peer_handshakes().await.unwrap();

    helper.down().await.unwrap();
    assert!(!h.mock.is_up());
    assert!(helper.stats().await.unwrap().is_none());
    assert!(helper.describe().contains("netloom-helper"));
}

#[tokio::test]
async fn backend_errors_keep_their_kind() {
    let h = start();
    *h.mock.fail_up.lock().unwrap() = true;
    let err = HelperBackend::new(h.socket.clone()).up(&tunnel()).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Tunnel, "{err}");
}

async fn raw(socket: &std::path::Path, line: &str) -> serde_json::Value {
    let s = UnixStream::connect(socket).await.unwrap();
    let (r, mut w) = s.into_split();
    let line = format!("{line}\n");
    // The helper may stop reading an oversized line and answer at once: write errors are fine.
    let writer = tokio::spawn(async move {
        let _ = w.write_all(line.as_bytes()).await;
        w
    });
    let mut out = String::new();
    BufReader::new(r).read_line(&mut out).await.unwrap();
    drop(writer);
    serde_json::from_str(&out).unwrap()
}

#[tokio::test]
async fn a_forged_config_never_reaches_the_tunnel() {
    let h = start();
    let mut w = tunnel().to_wire();
    w.dns_search.push("x\nPostUp = touch /tmp/pwned".into());
    let reply = raw(&h.socket, &json!({"op": "up", "config": w}).to_string()).await;
    assert_eq!(reply["error"]["kind"], "invalid_config", "{reply}");
    assert_eq!(h.mock.up_calls(), 0);
}

#[tokio::test]
async fn unknown_or_oversized_requests_are_refused() {
    let h = start();
    let reply = raw(&h.socket, r#"{"op": "exec", "cmd": "id"}"#).await;
    assert!(reply["error"].is_object(), "{reply}");
    let reply = raw(&h.socket, "not json").await;
    assert!(reply["error"].is_object(), "{reply}");
    // A huge line is cut off instead of being buffered without limit.
    let big = format!(r#"{{"op": "down", "pad": "{}"}}"#, "a".repeat(2 << 20));
    let reply = raw(&h.socket, &big).await;
    assert!(reply["error"].is_object(), "{reply}");
    // The helper keeps serving.
    HelperBackend::new(h.socket.clone()).down().await.unwrap();
}

#[tokio::test]
async fn no_helper_running_is_a_clear_error() {
    let dir = tempfile::tempdir().unwrap();
    let err = HelperBackend::new(dir.path().join("missing.sock")).up(&tunnel()).await.unwrap_err();
    assert_eq!(err.kind, ErrorKind::Tunnel);
    assert!(err.message.contains("netloom-helper"), "{}", err.message);
}
