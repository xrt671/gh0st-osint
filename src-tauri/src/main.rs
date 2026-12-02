// Sin consola en builds de release en Windows.
#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

fn main() {
    // Modo worker: analiza los metadatos de un archivo recibido por stdin, en un proceso
    // aparte (aislamiento frente a archivos hostiles). No inicia Tauri ni abre ventanas.
    if std::env::args().nth(1).as_deref() == Some(ghost_engine::METADATA_WORKER_ARG) {
        std::process::exit(ghost_engine::metadata_worker_main());
    }
    ghost_app_lib::run();
}
