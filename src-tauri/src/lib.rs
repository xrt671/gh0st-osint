//! Shell de escritorio de GH0ST.
//!
//! Esta capa solo traduce IPC ↔ servicios del motor. No contiene lógica de negocio: valida las
//! entradas, delega y convierte los errores en [`error::AppError`].

mod commands;
mod error;
mod ipc;
mod logging;

use tauri::Manager;
use tauri_plugin_window_state::StateFlags;

/// Arranca la aplicación. Cualquier fallo de arranque se registra antes de terminar.
pub fn run() {
    let ipc = ipc::builder();

    let result = tauri::Builder::default()
        // Recuerda tamaño, posición y estado de cada ventana entre sesiones.
        // La visibilidad no: la ventana principal se muestra en `setup`, ya con el fondo de su tema.
        .plugin(
            tauri_plugin_window_state::Builder::default()
                .with_state_flags(StateFlags::all() - StateFlags::VISIBLE)
                .build(),
        )
        // Solo se usa desde Rust (diálogos de exportar/importar); la WebView no tiene permisos.
        .plugin(tauri_plugin_dialog::init())
        // Actualizaciones firmadas, solo a petición del usuario (commands/update.rs). La WebView
        // no tiene permisos sobre el plugin.
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(commands::update::PendingUpdate::default())
        .manage(commands::appearance::Appearance::default())
        .invoke_handler(ipc.invoke_handler())
        .setup(move |app| {
            let log_dir = app.path().app_log_dir()?;
            let guard = logging::init(&log_dir)?;
            // El guard vacía el buffer de logs al cerrar; debe vivir lo mismo que la app.
            app.manage(guard);

            let data_dir = app.path().app_data_dir()?;
            let version = app.package_info().version.to_string();
            let workspace = std::sync::Arc::new(ghost_store::Workspace::open(&data_dir, &version)?);
            // User-Agent genérico: identifica la herramienta, nunca al investigador.
            let user_agent = format!("GH0ST/{version} (OSINT research tool)");
            let mut engine =
                ghost_engine::Engine::new(std::sync::Arc::clone(&workspace), &user_agent)?;
            // Los metadatos se analizan en subprocesos aislados con este mismo ejecutable.
            match std::env::current_exe() {
                Ok(exe) => engine = engine.with_metadata_worker(exe),
                Err(error) => {
                    tracing::warn!(%error, "sin subproceso de metadatos: análisis en proceso")
                }
            }
            app.manage(commands::investigations::AppState {
                workspace,
                engine: std::sync::Arc::new(engine),
            });

            // Tema guardado antes de mostrar la ventana: sin destello del tema contrario.
            let theme = commands::appearance::load(app.handle());
            app.state::<commands::appearance::Appearance>().set(theme);
            if let Some(window) = app.get_webview_window("main") {
                commands::appearance::apply(&window, theme);
                if let Err(error) = window.show().and_then(|()| window.set_focus()) {
                    tracing::error!(%error, "no se pudo mostrar la ventana principal");
                }
            }

            #[cfg(debug_assertions)]
            if let Err(error) = ipc::export_bindings(&ipc) {
                tracing::warn!(%error, "no se pudieron regenerar los bindings TypeScript");
            }
            ipc.mount_events(app);

            tracing::info!(
                version = app.package_info().version.to_string(),
                os = std::env::consts::OS,
                arch = std::env::consts::ARCH,
                "GH0ST iniciado"
            );
            Ok(())
        })
        .run(tauri::generate_context!());

    if let Err(error) = result {
        tracing::error!(%error, "GH0ST terminó con un error");
        eprintln!("GH0ST terminó con un error: {error}");
        std::process::exit(1);
    }
}
