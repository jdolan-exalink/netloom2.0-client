// Sin comandos para la UI: el plugin solo lo llama Rust (netloom-core) vía `run_mobile_plugin`.
const COMMANDS: &[&str] = &[];

fn main() {
    tauri_plugin::Builder::new(COMMANDS).android_path("android").build();
}
