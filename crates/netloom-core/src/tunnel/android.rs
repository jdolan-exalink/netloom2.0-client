//! Android (prueba de concepto): el túnel lo levanta el plugin Kotlin de la app
//! (`app/src-tauri/plugins/netloom-vpn`) con `VpnService` y el `GoBackend` de
//! wireguard-android. Este módulo no sabe nada de Tauri ni de JNI: habla con el plugin
//! a través de [`VpnBridge`], que la app implementa sobre el `PluginHandle`.
//!
//! El mesh (`wg set` sobre la interfaz levantada) todavía no está: `peer_handshakes`
//! y `apply_mesh` devuelven `Unsupported` y el controlador deja todo por el hub.
//!
//! Se compila también en los tests de escritorio para probar la traducción con un
//! puente simulado.

use super::{now_unix, TunnelBackend, TunnelStats};
use crate::error::{Error, ErrorKind, Result};
use crate::wgconf::TunnelConfig;
use async_trait::async_trait;
use std::sync::Arc;
use zeroize::Zeroizing;

/// Lo que devuelve el plugin: contadores totales y el último handshake (epoch en ms,
/// 0 si todavía no hubo ninguno), como los da `com.wireguard.android.backend.Statistics`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BridgeStats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub last_handshake_epoch_ms: u64,
}

/// Llamadas al plugin Kotlin. Son bloqueantes (esperan la respuesta del lado Java,
/// incluido el diálogo de permiso de VPN): el backend las corre en `spawn_blocking`.
pub trait VpnBridge: Send + Sync + 'static {
    /// Pide el permiso de VPN si hace falta y levanta el túnel con un `.conf` estilo wg-quick.
    fn up(&self, conf: &str) -> Result<()>;
    /// Baja el túnel (idempotente).
    fn down(&self) -> Result<()>;
    /// `None` si el túnel no está levantado.
    fn stats(&self) -> Result<Option<BridgeStats>>;
}

pub struct AndroidBackend {
    bridge: Arc<dyn VpnBridge>,
}

impl AndroidBackend {
    pub fn new(bridge: Arc<dyn VpnBridge>) -> Self {
        Self { bridge }
    }

    async fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&dyn VpnBridge) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let bridge = self.bridge.clone();
        tokio::task::spawn_blocking(move || f(bridge.as_ref()))
            .await
            .map_err(|e| Error::new(ErrorKind::Tunnel, format!("El plugin de VPN se interrumpió: {e}")))?
    }
}

/// Convierte lo que da el plugin a las estadísticas del núcleo.
pub fn to_tunnel_stats(s: BridgeStats, now_unix: u64) -> TunnelStats {
    let hs = s.last_handshake_epoch_ms / 1000;
    TunnelStats {
        rx_bytes: s.rx_bytes,
        tx_bytes: s.tx_bytes,
        last_handshake_secs: (hs > 0).then(|| now_unix.saturating_sub(hs)),
    }
}

#[async_trait]
impl TunnelBackend for AndroidBackend {
    async fn up(&self, cfg: &TunnelConfig) -> Result<()> {
        // El `.conf` lleva la clave privada: se borra de memoria al terminar.
        let conf = Zeroizing::new(cfg.to_conf());
        self.call(move |b| b.up(&conf)).await
    }

    async fn down(&self) -> Result<()> {
        self.call(|b| b.down()).await
    }

    async fn stats(&self) -> Result<Option<TunnelStats>> {
        let s = self.call(|b| b.stats()).await?;
        Ok(s.map(|s| to_tunnel_stats(s, now_unix())))
    }

    fn describe(&self) -> String {
        "Android VpnService + wireguard-go (GoBackend)".into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mesh::MeshAction;
    use std::sync::Mutex;

    fn sample() -> TunnelConfig {
        let v = serde_json::json!({
            "peer": {"private_key": "YAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=", "address": "100.79.0.6/32", "dns": ["1.1.1.1"]},
            "server": {"public_key": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=", "endpoint": "vpn.example.com:51820"},
            "interface": {"allowed_ips": ["100.79.0.0/16"]},
            "revision": 1
        });
        crate::wgconf::ServerConfig::from_json(&v).unwrap().tunnel
    }

    #[derive(Default)]
    struct FakeBridge {
        conf: Mutex<Option<String>>,
        deny: bool,
    }

    impl VpnBridge for FakeBridge {
        fn up(&self, conf: &str) -> Result<()> {
            if self.deny {
                return Err(Error::new(ErrorKind::Permission, "permiso de VPN denegado"));
            }
            *self.conf.lock().unwrap() = Some(conf.to_owned());
            Ok(())
        }
        fn down(&self) -> Result<()> {
            *self.conf.lock().unwrap() = None;
            Ok(())
        }
        fn stats(&self) -> Result<Option<BridgeStats>> {
            Ok(self.conf.lock().unwrap().as_ref().map(|_| BridgeStats {
                rx_bytes: 10,
                tx_bytes: 20,
                last_handshake_epoch_ms: 0,
            }))
        }
    }

    #[test]
    fn handshake_from_epoch_millis() {
        let s = BridgeStats { rx_bytes: 1, tx_bytes: 2, last_handshake_epoch_ms: 1_000_500 };
        assert_eq!(to_tunnel_stats(s, 1_030), TunnelStats { rx_bytes: 1, tx_bytes: 2, last_handshake_secs: Some(30) });
        assert_eq!(to_tunnel_stats(BridgeStats::default(), 1_030).last_handshake_secs, None);
    }

    #[tokio::test]
    async fn up_passes_wg_quick_conf_and_stats_follow_state() {
        let bridge = Arc::new(FakeBridge::default());
        let backend = AndroidBackend::new(bridge.clone());
        assert_eq!(backend.stats().await.unwrap(), None);

        let cfg = sample();
        backend.up(&cfg).await.unwrap();
        let conf = bridge.conf.lock().unwrap().clone().unwrap();
        assert_eq!(conf, cfg.to_conf());
        assert!(conf.starts_with("[Interface]\nPrivateKey = "));
        let st = backend.stats().await.unwrap().unwrap();
        assert_eq!((st.rx_bytes, st.tx_bytes, st.last_handshake_secs), (10, 20, None));

        backend.down().await.unwrap();
        assert_eq!(backend.stats().await.unwrap(), None);
    }

    #[tokio::test]
    async fn permission_denied_and_no_mesh() {
        let backend = AndroidBackend::new(Arc::new(FakeBridge { deny: true, ..Default::default() }));
        let cfg = sample();
        assert_eq!(backend.up(&cfg).await.unwrap_err().kind, ErrorKind::Permission);
        assert_eq!(backend.peer_handshakes().await.unwrap_err().kind, ErrorKind::Unsupported);
        let rm = MeshAction::Remove { public_key: "K".into() };
        assert_eq!(backend.apply_mesh(&rm).await.unwrap_err().kind, ErrorKind::Unsupported);
    }
}
