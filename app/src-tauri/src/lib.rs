//! Capa de escritorio: expone el núcleo a la UI mediante comandos Tauri, maneja
//! la bandeja del sistema y el ciclo de vida. No contiene lógica de VPN.

mod autostart;
mod logging;

use netloom_core::api::{self, ControlPlaneFactory, HttpFactory};
use netloom_core::controller::{self, ConnState, ControllerHandle, Deps, Timing};
use netloom_core::paths::AppPaths;
use netloom_core::profile::{Profile, Settings};
use netloom_core::secret::Secret;
use netloom_core::secrets::{KeyringStore, MemoryStore, SecretKind, SecretStore};
use netloom_core::store::Store;
use netloom_core::tunnel::{self, mock::MockBackend, TunnelBackend};
use netloom_core::{Error, ErrorKind};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use uuid::Uuid;

struct AppState {
    store: Arc<Mutex<Store>>,
    secrets: Arc<dyn SecretStore>,
    ctl: ControllerHandle,
    paths: AppPaths,
    demo: bool,
}

/// Error serializable para la UI: categoría estable + mensaje en español.
#[derive(Debug, Serialize)]
struct UiError {
    kind: ErrorKind,
    message: String,
}

impl From<Error> for UiError {
    fn from(e: Error) -> Self {
        Self { kind: e.kind, message: e.message }
    }
}

type CmdResult<T> = Result<T, UiError>;

#[derive(Debug, Serialize)]
struct ProfileView {
    #[serde(flatten)]
    profile: Profile,
    has_password: bool,
}

#[derive(Debug, Serialize)]
struct Snapshot {
    profiles: Vec<ProfileView>,
    active_id: Option<Uuid>,
    settings: Settings,
    state: ConnState,
    version: &'static str,
    platform: &'static str,
    demo: bool,
}

#[derive(Debug, Deserialize)]
struct SaveProfileInput {
    profile: Profile,
    /// `None` = no tocar la contraseña guardada.
    password: Option<String>,
}

fn view(st: &AppState, p: &Profile) -> ProfileView {
    let has_password = st.secrets.get(p.id, SecretKind::Password).ok().flatten().is_some_and(|s| !s.is_empty());
    ProfileView { profile: p.clone(), has_password }
}

fn busy_guard(st: &AppState) -> CmdResult<()> {
    match st.ctl.current() {
        ConnState::Disconnected | ConnState::Failed { .. } => Ok(()),
        _ => Err(Error::new(ErrorKind::Profile, "Desconectá la VPN antes de cambiar el nodo activo.").into()),
    }
}

#[tauri::command]
fn get_snapshot(st: State<'_, AppState>) -> Snapshot {
    let store = st.store.lock().unwrap();
    Snapshot {
        profiles: store.profiles().iter().map(|p| view(&st, p)).collect(),
        active_id: store.active().map(|p| p.id),
        settings: store.settings().clone(),
        state: st.ctl.current(),
        version: env!("CARGO_PKG_VERSION"),
        platform: std::env::consts::OS,
        demo: st.demo,
    }
}

#[tauri::command]
fn save_profile(st: State<'_, AppState>, input: SaveProfileInput) -> CmdResult<ProfileView> {
    let is_active_and_busy = {
        let store = st.store.lock().unwrap();
        store.active().is_some_and(|a| a.id == input.profile.id) && busy_guard(&st).is_err()
    };
    if is_active_and_busy {
        return Err(Error::new(ErrorKind::Profile, "Desconectá la VPN antes de editar el nodo en uso.").into());
    }
    let old_user = st.store.lock().unwrap().profile(input.profile.id).map(|p| p.username.clone());
    let saved = st.store.lock().unwrap().upsert(input.profile)?;
    let user_changed = old_user.is_some_and(|u| u != saved.username);
    let new_password = input.password.filter(|p| !p.is_empty());
    if let Some(pw) = &new_password {
        st.secrets.set(saved.id, SecretKind::Password, &Secret::new(pw.clone()))?;
    }
    if user_changed || new_password.is_some() {
        // Credenciales nuevas: la sesión anterior ya no sirve.
        st.secrets.delete(saved.id, SecretKind::Session)?;
    }
    Ok(view(&st, &saved))
}

#[tauri::command]
fn delete_profile(st: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    if st.store.lock().unwrap().active().is_some_and(|a| a.id == id) {
        busy_guard(&st)?;
    }
    st.store.lock().unwrap().delete(id)?;
    st.secrets.delete_all(id)?;
    Ok(())
}

#[tauri::command]
fn set_active(st: State<'_, AppState>, id: Uuid) -> CmdResult<()> {
    busy_guard(&st)?;
    st.store.lock().unwrap().set_active(id)?;
    Ok(())
}

#[tauri::command]
fn connect(st: State<'_, AppState>) {
    st.ctl.connect();
}

#[tauri::command]
fn disconnect(st: State<'_, AppState>) {
    st.ctl.disconnect();
}

#[tauri::command]
fn save_settings(st: State<'_, AppState>, settings: Settings) -> CmdResult<Settings> {
    let prev = st.store.lock().unwrap().settings().clone();
    if prev.start_on_boot != settings.start_on_boot && !st.demo {
        autostart::set(settings.start_on_boot)?;
    }
    st.store.lock().unwrap().set_settings(settings.clone())?;
    Ok(settings)
}

#[tauri::command]
async fn probe_fingerprint(url: String) -> CmdResult<String> {
    Ok(api::probe_fingerprint(&url).await?)
}

#[tauri::command]
fn read_logs(st: State<'_, AppState>, max_lines: Option<usize>) -> Vec<String> {
    logging::tail(&st.paths.log_dir, max_lines.unwrap_or(400))
}

#[tauri::command]
async fn quit(app: AppHandle) {
    shutdown_and_exit(app).await;
}

async fn shutdown_and_exit(app: AppHandle) {
    let ctl = app.state::<AppState>().ctl.clone();
    tracing::info!("[app] cerrando: bajando el túnel");
    ctl.shutdown(Duration::from_secs(30)).await;
    app.exit(0);
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn state_label(s: &ConnState) -> (&'static str, &'static str) {
    match s {
        ConnState::Connected(_) => ("NETLoom: protegido", "Desconectar"),
        ConnState::Connecting { .. } => ("NETLoom: conectando…", "Cancelar"),
        ConnState::Reconnecting { .. } => ("NETLoom: reconectando…", "Desconectar"),
        ConnState::Disconnecting => ("NETLoom: desconectando…", "Conectar"),
        ConnState::Failed { .. } => ("NETLoom: error de conexión", "Conectar"),
        ConnState::Disconnected => ("NETLoom: desconectado", "Conectar"),
    }
}

fn setup_tray(app: &AppHandle) -> tauri::Result<()> {
    let toggle = MenuItem::with_id(app, "toggle", "Conectar", true, None::<&str>)?;
    let show = MenuItem::with_id(app, "show", "Abrir NETLoom", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Salir", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&toggle, &show, &PredefinedMenuItem::separator(app)?, &quit])?;

    let icon_off = tauri::image::Image::from_bytes(include_bytes!("../icons/tray-off.png"))?;
    let icon_on = tauri::image::Image::from_bytes(include_bytes!("../icons/tray-on.png"))?;

    let tray = TrayIconBuilder::with_id("main")
        .icon(icon_off.clone())
        .tooltip("NETLoom: desconectado")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "toggle" => {
                let st = app.state::<AppState>();
                match st.ctl.current() {
                    ConnState::Disconnected | ConnState::Failed { .. } => st.ctl.connect(),
                    _ => st.ctl.disconnect(),
                }
            }
            "show" => show_main(app),
            "quit" => {
                let app = app.clone();
                tauri::async_runtime::spawn(shutdown_and_exit(app));
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                let app = tray.app_handle();
                match app.get_webview_window("main") {
                    Some(w) if w.is_visible().unwrap_or(false) => {
                        let _ = w.hide();
                    }
                    _ => show_main(app),
                }
            }
        })
        .build(app)?;

    // Refleja el estado del actor en la bandeja y en la UI.
    let mut rx = app.state::<AppState>().ctl.subscribe();
    let app2 = app.clone();
    tauri::async_runtime::spawn(async move {
        loop {
            let s = rx.borrow_and_update().clone();
            let (tip, action) = state_label(&s);
            let _ = tray.set_tooltip(Some(tip));
            let _ = toggle.set_text(action);
            let _ = tray.set_icon(Some(if matches!(s, ConnState::Connected(_)) { icon_on.clone() } else { icon_off.clone() }));
            let _ = app2.emit("conn-state", &s);
            if rx.changed().await.is_err() {
                break;
            }
        }
    });
    Ok(())
}

pub fn run() {
    let demo = std::env::var("NETLOOM_DEMO").is_ok_and(|v| v == "1");
    // El modo demo usa una carpeta temporal para no tocar la configuración real.
    let paths = if demo {
        AppPaths::under(std::env::temp_dir().join("netloom-demo"))
    } else {
        AppPaths::discover().expect("carpetas de la app")
    };
    paths.ensure().expect("crear carpetas de la app");
    let _log_guard = logging::init(&paths.log_dir);
    tracing::info!("[app] NETLoom {} en {}{}", env!("CARGO_PKG_VERSION"), std::env::consts::OS, if demo { " (demo)" } else { "" });

    let store = Arc::new(Mutex::new(Store::open(&paths.config_dir).expect("abrir configuración")));
    let secrets: Arc<dyn SecretStore> = if demo { Arc::new(MemoryStore::default()) } else { Arc::new(KeyringStore) };
    let api: Arc<dyn ControlPlaneFactory> = if demo { Arc::new(api::demo::DemoFactory) } else { Arc::new(HttpFactory) };
    let backend: Arc<dyn TunnelBackend> = if demo {
        let mock = MockBackend::default();
        // En el demo, un equipo del mesh "responde" el enlace directo y el otro queda por el hub.
        mock.mesh_reachable.lock().unwrap().push(api::demo::DEMO_MESH_DIRECT.into());
        Arc::new(mock)
    } else {
        Arc::from(tunnel::platform_backend(paths.tunnel_dir.clone()))
    };

    if demo {
        seed_demo(&store, &secrets);
    }

    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| show_main(app)))
        .setup(move |app| {
            // El actor vive en el runtime de Tauri.
            let ctl = tauri::async_runtime::block_on(async {
                controller::spawn(Deps {
                    store: store.clone(),
                    secrets: secrets.clone(),
                    api,
                    backend,
                    local_ips: Arc::new(netloom_core::routing::local_ips),
                    timing: Timing::default(),
                    posture: netloom_core::posture::spawn_collector(),
                })
            });
            let auto = store.lock().unwrap().settings().auto_connect;
            app.manage(AppState { store, secrets, ctl: ctl.clone(), paths, demo });
            setup_tray(app.handle())?;
            if auto {
                ctl.connect();
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // Cerrar la ventana la oculta: la VPN sigue activa desde la bandeja.
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_snapshot,
            save_profile,
            delete_profile,
            set_active,
            connect,
            disconnect,
            save_settings,
            probe_fingerprint,
            read_logs,
            quit,
        ])
        .build(tauri::generate_context!())
        .expect("error al construir la app")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                // Salida no pedida por nosotros (p. ej. cierre de sesión): bajar el túnel primero.
                if code.is_none() {
                    api.prevent_exit();
                    let app = app.clone();
                    tauri::async_runtime::spawn(shutdown_and_exit(app));
                }
            }
        });
}

fn seed_demo(store: &Arc<Mutex<Store>>, secrets: &Arc<dyn SecretStore>) {
    let mut s = store.lock().unwrap();
    if !s.profiles().is_empty() {
        // Los secretos del modo demo viven en memoria: se reponen en cada arranque.
        for p in s.profiles() {
            let _ = secrets.set(p.id, SecretKind::Password, &Secret::new("demo"));
        }
        return;
    }
    let mut first = None;
    for (name, url, user) in [
        ("Oficina Central", "https://vpn.netloom.io:7772", "ana"),
        ("Planta Rosario", "https://rosario.netloom.io:7772", "ana"),
    ] {
        if let Ok(p) = s.upsert(Profile::new(name, url, user)) {
            let _ = secrets.set(p.id, SecretKind::Password, &Secret::new("demo"));
            first.get_or_insert(p.id);
        }
    }
    if let Some(id) = first {
        let _ = s.set_active(id);
    }
}
