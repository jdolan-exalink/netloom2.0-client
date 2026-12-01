fn main() {
    // En Windows la app necesita permisos de administrador para crear el servicio
    // del túnel: el manifiesto pide elevación (UAC) una sola vez al abrirla.
    let mut windows = tauri_build::WindowsAttributes::new();
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        windows = windows.app_manifest(include_str!("netloom.exe.manifest"));
    }
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("tauri-build falló");
}
