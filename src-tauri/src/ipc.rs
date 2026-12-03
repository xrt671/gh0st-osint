//! Registro de comandos IPC y generación de bindings TypeScript (ADR 0005).

use tauri_specta::{Builder, ErrorHandlingMode, collect_commands};

use crate::commands;

/// Ruta de los bindings generados, relativa a este crate.
#[cfg(any(debug_assertions, test))]
const BINDINGS_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ui/bindings.ts");

pub fn builder() -> Builder<tauri::Wry> {
    Builder::<tauri::Wry>::new()
        // Los errores llegan a la UI como `{ status: "error", error: AppError }`, tipados.
        .error_handling(ErrorHandlingMode::Result)
        .commands(collect_commands![
            commands::app::app_info,
            commands::appearance::set_appearance,
            commands::app::set_language,
            commands::update::check_for_update,
            commands::update::install_update,
            commands::windows::open_view_window,
            commands::investigations::list_investigations,
            commands::investigations::create_investigation,
            commands::investigations::get_investigation,
            commands::investigations::update_investigation,
            commands::investigations::duplicate_investigation,
            commands::investigations::export_investigation,
            commands::investigations::import_investigation,
            commands::investigations::delete_investigation,
            commands::investigations::list_notes,
            commands::investigations::add_note,
            commands::investigations::update_note,
            commands::investigations::delete_note,
            commands::investigations::list_activity,
            commands::investigations::verify_activity,
            commands::intel::run_domain_lookup,
            commands::intel::cancel_job,
            commands::intel::get_domain_view,
            commands::intel::list_investigated_domains,
            commands::intel::get_entity_provenance,
            commands::intel::get_artifact,
            commands::intel::get_graph,
            commands::intel::get_network_settings,
            commands::intel::set_network_settings,
            commands::ip::run_ip_lookup,
            commands::ip::get_ip_view,
            commands::ip::list_ip_candidates,
            commands::ip::list_investigated_ips,
            commands::ip::get_geo_db_status,
            commands::ip::download_geo_db,
            commands::ip::import_geo_db,
            commands::certificate::run_certificate_lookup,
            commands::certificate::get_certificate_view,
            commands::certificate::list_certificate_targets,
            commands::email::run_email_lookup,
            commands::email::get_email_view,
            commands::email::list_email_targets,
            commands::email::check_pwned_password,
            commands::email::get_api_keys,
            commands::email::set_api_key,
            commands::email::delete_api_key,
            commands::metadata::analyze_metadata_files,
            commands::metadata::get_metadata_view,
            commands::metadata::list_metadata_documents,
            commands::organization::search_organizations,
            commands::organization::run_organization_lookup,
            commands::organization::list_organizations,
            commands::organization::get_organization_view,
            commands::threat::run_threat_lookup,
            commands::threat::list_threat_targets,
            commands::threat::get_threat_view,
            commands::threat::list_custom_sources,
            commands::threat::save_custom_source,
            commands::threat::delete_custom_source,
            commands::threat::set_custom_source_key,
            commands::threat::delete_custom_source_key,
            commands::report::preview_report,
            commands::report::export_report,
            commands::graph::list_expansions,
            commands::graph::expand_entity,
            commands::graph::list_graph_views,
            commands::graph::save_graph_view,
            commands::graph::delete_graph_view,
            commands::graph::export_graph,
            commands::inference::run_inference,
            commands::inference::get_inference_overview,
            commands::inference::explain_relationship,
            commands::inference::set_relationship_status,
        ])
}

/// Solo en desarrollo y en los tests: los builds de release no escriben en el código fuente.
#[cfg(any(debug_assertions, test))]
pub fn export_bindings(builder: &Builder<tauri::Wry>) -> Result<(), specta_typescript::Error> {
    builder.export(specta_typescript::Typescript::default(), BINDINGS_PATH)
}

#[cfg(test)]
mod tests {
    /// Regenera `ui/bindings.ts`. La CI ejecuta este test y comprueba con `git diff` que el
    /// archivo versionado está al día.
    #[test]
    fn bindings_are_exportable() {
        let result = super::export_bindings(&super::builder());
        assert!(result.is_ok(), "{result:?}");
    }
}
