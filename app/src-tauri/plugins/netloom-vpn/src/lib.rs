//! Plugin móvil de NETLoom. En Android registra la clase Kotlin `VpnPlugin`
//! (`android/`), que levanta el túnel con `VpnService` y el `GoBackend` de
//! wireguard-android, y expone [`bridge`] para que el núcleo la use como
//! `netloom_core::tunnel::android::VpnBridge`.
//!
//! En escritorio el plugin no hace nada (la app ni siquiera lo registra).

use tauri::plugin::{Builder, TauriPlugin};
use tauri::Runtime;

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub use android::{bridge, PluginBridge};

pub fn init<R: Runtime>() -> TauriPlugin<R> {
    Builder::new("netloom-vpn")
        .setup(|_app, _api| {
            #[cfg(target_os = "android")]
            {
                use tauri::Manager;
                let handle = _api.register_android_plugin("ar.com.exalink.netloom.vpn", "VpnPlugin")?;
                _app.manage(android::PluginBridge::new(handle));
            }
            Ok(())
        })
        .build()
}
