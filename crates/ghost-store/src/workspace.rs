//! API pública del almacenamiento: el conjunto de investigaciones de un usuario.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use ghost_core::custom_source::CustomSource;
use ghost_core::investigation::NAME_RULE;
use ghost_core::provenance::SourceOutcome;
use ghost_core::settings::NetworkSettings;
use ghost_core::{
    ActivityAction, EntityRef, InvestigationId, InvestigationPatch, NewInvestigation, OpsecProfile,
};
use serde_json::json;
use uuid::Uuid;

use crate::catalog::{Catalog, CatalogRow};
use crate::cert_views::CertificateView;
use crate::email_views::EmailView;
use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;
use crate::graph_views::{ExpansionTarget, GraphViewRecord};
use crate::inference::{
    AnalystDecision, InferenceOverview, InferenceStats, RelationshipExplanation,
};
use crate::ingest::{IngestStats, RunStatus};
use crate::ip_views::{IpCandidate, IpView};
use crate::metadata_views::MetadataView;
use crate::model::{
    ActivityEntry, ChainStatus, InvestigationDetail, InvestigationMeta, InvestigationSummary, Note,
};
use crate::organization_views::{OrganizationListItem, OrganizationView};
use crate::report_data::{ReportData, ReportOptions};
use crate::threat_views::{ThreatListItem, ThreatView};
use crate::views::{ArtifactView, DomainView, EntityProvenance, GraphData, InvestigatedTarget};

const CATALOG_FILE: &str = "catalog.db";
const INVESTIGATIONS_DIR: &str = "investigations";
/// Extensión de las investigaciones nuevas. Las creadas antes del cambio de nombre conservan
/// `.ghost`: el catálogo guarda el nombre de archivo de cada una.
const EXTENSION: &str = "gh0st";

/// Raíz de datos de GH0ST. Serializa todas las operaciones con un mutex: es una aplicación de
/// escritorio de un solo usuario y las operaciones son cortas, salvo exportar/duplicar.
#[derive(Debug)]
pub struct Workspace {
    root: PathBuf,
    investigations_dir: PathBuf,
    app_version: String,
    catalog: Mutex<Catalog>,
    /// Investigaciones ya abiertas en este proceso: en la primera apertura se cierran las
    /// ejecuciones que quedaron «en curso» de una sesión anterior.
    recovered: Mutex<HashSet<InvestigationId>>,
}

impl Workspace {
    /// Abre (o crea) el espacio de trabajo en `root`.
    pub fn open(root: &Path, app_version: &str) -> Result<Self> {
        let investigations_dir = root.join(INVESTIGATIONS_DIR);
        std::fs::create_dir_all(&investigations_dir)?;
        let catalog = Catalog::open(&root.join(CATALOG_FILE))?;
        tracing::info!(root = %root.display(), "espacio de trabajo abierto");
        Ok(Self {
            root: root.to_path_buf(),
            investigations_dir,
            app_version: app_version.to_owned(),
            catalog: Mutex::new(catalog),
            recovered: Mutex::new(HashSet::new()),
        })
    }

    /// Directorio de datos de la aplicación (otros componentes guardan aquí sus archivos,
    /// p. ej. la base de geolocalización).
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn catalog(&self) -> MutexGuard<'_, Catalog> {
        // Un pánico con el mutex tomado no deja el catálogo inconsistente: SQLite revierte la
        // transacción abierta. Se recupera el guard en lugar de propagar el envenenamiento.
        self.catalog
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn path_for(&self, file_name: &str) -> PathBuf {
        self.investigations_dir.join(file_name)
    }

    fn file_name_for(id: InvestigationId) -> String {
        format!("{id}.{EXTENSION}")
    }

    fn open_file(&self, row: &CatalogRow) -> Result<InvestigationFile> {
        InvestigationFile::open(&self.path_for(&row.file_name))
    }

    fn summary(&self, row: CatalogRow) -> InvestigationSummary {
        let file_missing = !self.path_for(&row.file_name).is_file();
        InvestigationSummary {
            id: row.id,
            name: row.name,
            objective: row.objective,
            opsec_profile: row.opsec_profile,
            created_at: row.created_at,
            updated_at: row.updated_at,
            last_opened_at: row.last_opened_at,
            file_missing,
        }
    }

    // ── Ciclo de vida ─────────────────────────────────────────────────────────────────────

    pub fn list(&self) -> Result<Vec<InvestigationSummary>> {
        let rows = self.catalog().list()?;
        Ok(rows.into_iter().map(|row| self.summary(row)).collect())
    }

    pub fn create(&self, new: &NewInvestigation) -> Result<InvestigationSummary> {
        let new = new.validated()?;
        let catalog = self.catalog();
        let id = InvestigationId::new();
        let file_name = Self::file_name_for(id);
        let path = self.path_for(&file_name);

        let (_, meta) = InvestigationFile::create(&path, id, &new, &self.app_version)?;
        if let Err(error) = catalog.insert(&meta, &file_name) {
            remove_database_files(&path);
            return Err(error);
        }
        tracing::info!(%id, "investigación creada");
        Ok(self.summary(catalog.get(id)?))
    }

    /// Detalle completo. `mark_opened` actualiza la fecha de última apertura en el catálogo.
    pub fn detail(&self, id: InvestigationId, mark_opened: bool) -> Result<InvestigationDetail> {
        let catalog = self.catalog();
        let row = catalog.get(id)?;
        let path = self.path_for(&row.file_name);
        let file = self.open_file(&row)?;
        let meta = file.meta()?;
        if mark_opened {
            catalog.touch_opened(id)?;
        }
        // El archivo es la fuente de verdad: se corrige la caché si difiere.
        if meta.name != row.name || meta.updated_at != row.updated_at {
            catalog.sync(&meta)?;
        }
        let size = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        Ok(InvestigationDetail {
            stats: file.stats()?,
            file_path: path.display().to_string(),
            // Exacto hasta 2^53 bytes; suficiente para cualquier archivo realista.
            #[allow(clippy::cast_precision_loss)]
            file_size_bytes: size as f64,
            meta,
        })
    }

    pub fn update(
        &self,
        id: InvestigationId,
        patch: &InvestigationPatch,
    ) -> Result<InvestigationMeta> {
        let patch = patch.validated()?;
        let catalog = self.catalog();
        let row = catalog.get(id)?;
        let meta = self.open_file(&row)?.update_meta(&patch)?;
        catalog.sync(&meta)?;
        Ok(meta)
    }

    pub fn duplicate(&self, id: InvestigationId, new_name: &str) -> Result<InvestigationSummary> {
        let new_name = NAME_RULE.apply(new_name)?;
        let catalog = self.catalog();
        let row = catalog.get(id)?;
        let source = self.open_file(&row)?;
        let source_meta = source.meta()?;

        let new_id = InvestigationId::new();
        let file_name = Self::file_name_for(new_id);
        let path = self.path_for(&file_name);
        source.vacuum_into(&path)?;
        drop(source);

        let result = InvestigationFile::open(&path)
            .and_then(|mut copy| copy.reidentify_as_duplicate(new_id, &new_name, &source_meta))
            .and_then(|meta| catalog.insert(&meta, &file_name));
        if let Err(error) = result {
            remove_database_files(&path);
            return Err(error);
        }
        tracing::info!(source = %id, copy = %new_id, "investigación duplicada");
        Ok(self.summary(catalog.get(new_id)?))
    }

    /// Exporta una copia autocontenida a `dest`. Si `dest` existe se sustituye: el llamador
    /// debe haber obtenido la confirmación del usuario (p. ej. el diálogo del sistema).
    pub fn export(&self, id: InvestigationId, dest: &Path) -> Result<()> {
        let catalog = self.catalog();
        let row = catalog.get(id)?;
        let source_path = self.path_for(&row.file_name);
        if same_file(&source_path, dest) {
            return Err(StoreError::SameFile);
        }
        let file = self.open_file(&row)?;
        let exported_name = dest.file_name().map(|n| n.to_string_lossy().into_owned());
        // Se registra antes de copiar para que la copia incluya su propia exportación.
        file.log_system(
            ActivityAction::InvestigationExported,
            json!({ "fileName": exported_name }),
        )?;
        if dest.exists() {
            std::fs::remove_file(dest)?;
        }
        file.vacuum_into(dest)?;
        tracing::info!(%id, dest = %dest.display(), "investigación exportada");
        Ok(())
    }

    /// Importa un archivo `.gh0st` ajeno. No modifica el original.
    pub fn import(&self, source: &Path) -> Result<InvestigationSummary> {
        let foreign = InvestigationFile::inspect_foreign(source)?;
        let catalog = self.catalog();
        if catalog.contains(foreign.id)? {
            return Err(StoreError::AlreadyExists(foreign.id));
        }
        let file_name = Self::file_name_for(foreign.id);
        let path = self.path_for(&file_name);
        if same_file(source, &path) {
            return Err(StoreError::SameFile);
        }
        // Un archivo huérfano (sin entrada en el catálogo) se sustituye.
        remove_database_files(&path);

        crate::db::connect(source, crate::db::Mode::ReadOnly)?
            .execute("VACUUM INTO ?1", [path.to_string_lossy().as_ref()])?;

        let original = source.file_name().map(|n| n.to_string_lossy().into_owned());
        let result = InvestigationFile::open(&path).and_then(|file| {
            file.log_system(
                ActivityAction::InvestigationImported,
                json!({ "fileName": original }),
            )?;
            let meta = file.meta()?;
            catalog.insert(&meta, &file_name)
        });
        if let Err(error) = result {
            remove_database_files(&path);
            return Err(error);
        }
        tracing::info!(id = %foreign.id, "investigación importada");
        Ok(self.summary(catalog.get(foreign.id)?))
    }

    /// Elimina la investigación y su archivo. Irreversible.
    pub fn delete(&self, id: InvestigationId) -> Result<()> {
        let catalog = self.catalog();
        let row = catalog.get(id)?;
        let path = self.path_for(&row.file_name);
        for file in database_files(&path) {
            match std::fs::remove_file(&file) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(StoreError::Io(e)),
            }
        }
        catalog.remove(id)?;
        catalog.audit(
            "investigation.deleted",
            Some(id),
            &json!({ "name": row.name }),
        )?;
        tracing::info!(%id, "investigación eliminada");
        Ok(())
    }

    // ── Notas e historial ─────────────────────────────────────────────────────────────────

    fn with_file<T>(
        &self,
        id: InvestigationId,
        f: impl FnOnce(&mut InvestigationFile) -> Result<T>,
    ) -> Result<T> {
        let catalog = self.catalog();
        let row = catalog.get(id)?;
        let mut file = self.open_file(&row)?;
        // Ninguna tarea de este proceso puede estar en curso antes de la primera apertura:
        // lo que figure «en curso» viene de una sesión que se cerró a mitad de una tarea.
        let first_open = self
            .recovered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id);
        if first_open {
            let interrupted = file.recover_interrupted_runs()?;
            if interrupted > 0 {
                tracing::warn!(%id, interrupted, "ejecuciones interrumpidas cerradas");
            }
        }
        f(&mut file)
    }

    pub fn notes(&self, id: InvestigationId) -> Result<Vec<Note>> {
        self.with_file(id, |f| f.notes())
    }

    pub fn add_note(&self, id: InvestigationId, body: &str) -> Result<Note> {
        self.with_file(id, |f| f.add_note(body))
    }

    pub fn update_note(&self, id: InvestigationId, note: Uuid, body: &str) -> Result<Note> {
        self.with_file(id, |f| f.update_note(note, body))
    }

    pub fn delete_note(&self, id: InvestigationId, note: Uuid) -> Result<()> {
        self.with_file(id, |f| f.delete_note(note))
    }

    pub fn activity(
        &self,
        id: InvestigationId,
        before: Option<u32>,
        limit: u32,
    ) -> Result<Vec<ActivityEntry>> {
        self.with_file(id, |f| f.activity(before, limit.clamp(1, 500)))
    }

    pub fn verify_activity(&self, id: InvestigationId) -> Result<ChainStatus> {
        self.with_file(id, |f| f.verify_activity())
    }

    // ── Recolección y procedencia ─────────────────────────────────────────────────────────

    pub fn opsec_profile(&self, id: InvestigationId) -> Result<OpsecProfile> {
        self.with_file(id, |f| f.opsec_profile())
    }

    /// Registra el inicio de una ejecución de un módulo sobre una entidad.
    pub fn begin_run(
        &self,
        id: InvestigationId,
        module: &str,
        input: &EntityRef,
        params: &serde_json::Value,
    ) -> Result<Uuid> {
        self.with_file(id, |f| f.begin_run(module, input, params))
    }

    /// Guarda el resultado de una fuente (artefactos, observaciones, entidades, relaciones).
    pub fn ingest(
        &self,
        id: InvestigationId,
        run: Uuid,
        outcome: &SourceOutcome,
    ) -> Result<IngestStats> {
        self.with_file(id, |f| f.ingest(run, outcome))
    }

    pub fn finish_run(
        &self,
        id: InvestigationId,
        run: Uuid,
        status: RunStatus,
        summary: &serde_json::Value,
    ) -> Result<()> {
        self.with_file(id, |f| f.finish_run(run, status, summary))
    }

    // ── Informes ──────────────────────────────────────────────────────────────────────────

    /// Instantánea de la investigación para un informe.
    pub fn report_data(&self, id: InvestigationId, options: &ReportOptions) -> Result<ReportData> {
        self.with_file(id, |f| f.report_data(options))
    }

    /// Deja constancia en el historial de un informe exportado.
    pub fn log_report(
        &self,
        id: InvestigationId,
        format: &str,
        title: &str,
        sha256: &str,
    ) -> Result<()> {
        self.with_file(id, |f| f.log_report(format, title, sha256))
    }

    // ── Mapa interactivo ──────────────────────────────────────────────────────────────────

    pub fn graph_views(&self, id: InvestigationId) -> Result<Vec<GraphViewRecord>> {
        self.with_file(id, |f| f.graph_views())
    }

    /// Guarda una vista del mapa (si ya existe una con ese nombre, la sustituye).
    pub fn save_graph_view(
        &self,
        id: InvestigationId,
        name: &str,
        state: &str,
    ) -> Result<GraphViewRecord> {
        self.with_file(id, |f| f.save_graph_view(name, state))
    }

    pub fn delete_graph_view(&self, id: InvestigationId, view: &str) -> Result<()> {
        self.with_file(id, |f| f.delete_graph_view(view))
    }

    /// Tipo, forma canónica y LEI de una entidad, para lanzar un módulo sobre ella.
    pub fn expansion_target(&self, id: InvestigationId, entity: &str) -> Result<ExpansionTarget> {
        self.with_file(id, |f| f.expansion_target(entity))
    }

    // ── Inferencia y decisiones del analista ──────────────────────────────────────────────

    /// Recalcula las relaciones inferidas de la investigación.
    pub fn run_inference(&self, id: InvestigationId) -> Result<InferenceStats> {
        self.with_file(id, |f| f.run_inference())
    }

    pub fn inference_overview(&self, id: InvestigationId) -> Result<InferenceOverview> {
        self.with_file(id, |f| f.inference_overview())
    }

    pub fn explain_relationship(
        &self,
        id: InvestigationId,
        relationship: &str,
    ) -> Result<RelationshipExplanation> {
        self.with_file(id, |f| f.explain_relationship(relationship))
    }

    /// Verifica, disputa o refuta una relación, o la devuelve al cálculo automático. Queda en
    /// el historial y recalcula las inferencias que dependen de ella.
    pub fn set_relationship_status(
        &self,
        id: InvestigationId,
        relationship: &str,
        decision: AnalystDecision,
        reason: Option<&str>,
    ) -> Result<()> {
        self.with_file(id, |f| {
            f.set_relationship_status(relationship, decision, reason)
        })
    }

    pub fn domain_view(&self, id: InvestigationId, canonical_domain: &str) -> Result<DomainView> {
        self.with_file(id, |f| f.domain_view(canonical_domain))
    }

    pub fn ip_view(&self, id: InvestigationId, canonical_ip: &str) -> Result<IpView> {
        self.with_file(id, |f| f.ip_view(canonical_ip))
    }

    pub fn certificate_view(
        &self,
        id: InvestigationId,
        canonical_domain: &str,
    ) -> Result<CertificateView> {
        self.with_file(id, |f| f.certificate_view(canonical_domain))
    }

    /// `canonical`: dirección de correo o dominio, ya normalizados.
    pub fn email_view(&self, id: InvestigationId, canonical: &str) -> Result<EmailView> {
        self.with_file(id, |f| f.email_view(canonical))
    }

    pub fn metadata_view(&self, id: InvestigationId, sha256: &str) -> Result<MetadataView> {
        self.with_file(id, |f| f.metadata_view(sha256))
    }

    pub fn organizations(&self, id: InvestigationId) -> Result<Vec<OrganizationListItem>> {
        self.with_file(id, |f| f.organizations())
    }

    pub fn organization_by_lei(&self, id: InvestigationId, lei: &str) -> Result<Option<String>> {
        self.with_file(id, |f| f.organization_by_lei(lei))
    }

    pub fn organization_view(
        &self,
        id: InvestigationId,
        entity_id: &str,
    ) -> Result<OrganizationView> {
        self.with_file(id, |f| f.organization_view(entity_id))
    }

    pub fn threat_targets(&self, id: InvestigationId) -> Result<Vec<ThreatListItem>> {
        self.with_file(id, |f| f.threat_targets())
    }

    pub fn threat_view(&self, id: InvestigationId, entity_id: &str) -> Result<ThreatView> {
        self.with_file(id, |f| f.threat_view(entity_id))
    }

    /// SHA-256 del archivo analizado cuyo hash (`file.md5`, `file.sha1`, `file.sha256`) es
    /// `hex`.
    pub fn document_by_hash(
        &self,
        id: InvestigationId,
        predicate: &str,
        hex: &str,
    ) -> Result<Option<String>> {
        self.with_file(id, |f| f.document_by_hash(predicate, hex))
    }

    pub fn ip_candidates(&self, id: InvestigationId) -> Result<Vec<IpCandidate>> {
        self.with_file(id, |f| f.ip_candidates())
    }

    pub fn investigated(
        &self,
        id: InvestigationId,
        module: &str,
    ) -> Result<Vec<InvestigatedTarget>> {
        self.with_file(id, |f| f.investigated(module))
    }

    pub fn entity_provenance(
        &self,
        id: InvestigationId,
        entity_id: &str,
    ) -> Result<EntityProvenance> {
        self.with_file(id, |f| f.entity_provenance(entity_id))
    }

    pub fn artifact(&self, id: InvestigationId, artifact_id: &str) -> Result<ArtifactView> {
        self.with_file(id, |f| f.artifact(artifact_id))
    }

    pub fn graph(&self, id: InvestigationId, max_edges: u32) -> Result<GraphData> {
        self.with_file(id, |f| f.graph(max_edges.clamp(1, 20_000)))
    }

    // ── Ajustes ───────────────────────────────────────────────────────────────────────────

    pub fn network_settings(&self) -> Result<NetworkSettings> {
        Ok(self
            .catalog()
            .setting(NETWORK_SETTINGS)?
            .unwrap_or_default())
    }

    pub fn set_network_settings(&self, settings: &NetworkSettings) -> Result<()> {
        self.catalog().set_setting(NETWORK_SETTINGS, settings)
    }

    /// Fuentes personalizadas (Threat Intelligence). Sin claves: esas van al llavero.
    pub fn custom_sources(&self) -> Result<Vec<CustomSource>> {
        Ok(self.catalog().setting(CUSTOM_SOURCES)?.unwrap_or_default())
    }

    pub fn set_custom_sources(&self, sources: &[CustomSource]) -> Result<()> {
        self.catalog().set_setting(CUSTOM_SOURCES, &sources)
    }
}

const NETWORK_SETTINGS: &str = "network";
const CUSTOM_SOURCES: &str = "custom_sources";

/// El archivo principal y los auxiliares del modo WAL.
fn database_files(path: &Path) -> [PathBuf; 3] {
    let with_suffix = |suffix: &str| {
        let mut name = path.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    };
    [path.to_path_buf(), with_suffix("-wal"), with_suffix("-shm")]
}

fn remove_database_files(path: &Path) {
    for file in database_files(path) {
        if let Err(error) = std::fs::remove_file(&file)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(file = %file.display(), %error, "no se pudo borrar un archivo temporal");
        }
    }
}

/// Compara rutas resolviendo enlaces y mayúsculas del sistema de archivos cuando existen.
fn same_file(a: &Path, b: &Path) -> bool {
    let resolve = |p: &Path| {
        p.canonicalize().ok().or_else(|| {
            let parent = p.parent()?.canonicalize().ok()?;
            Some(parent.join(p.file_name()?))
        })
    };
    match (resolve(a), resolve(b)) {
        (Some(a), Some(b)) => a == b,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::ChainStatus;
    use ghost_core::OpsecProfile;
    use tempfile::TempDir;

    fn workspace() -> (TempDir, Workspace) {
        let dir = tempfile::tempdir().expect("tempdir");
        let ws = Workspace::open(dir.path(), "0.1.0-test").expect("workspace");
        (dir, ws)
    }

    fn new(name: &str) -> NewInvestigation {
        NewInvestigation {
            name: name.into(),
            objective: "Mapear la infraestructura pública".into(),
            description: "Descripción".into(),
            opsec_profile: OpsecProfile::Standard,
        }
    }

    #[test]
    fn create_list_and_detail() {
        let (_dir, ws) = workspace();
        let created = ws.create(&new("  ACME  ")).unwrap();
        assert_eq!(created.name, "ACME");
        assert!(!created.file_missing);

        let list = ws.list().unwrap();
        assert_eq!(list.len(), 1);

        let detail = ws.detail(created.id, true).unwrap();
        assert_eq!(detail.meta.objective, "Mapear la infraestructura pública");
        assert_eq!(detail.meta.created_with, "0.1.0-test");
        assert_eq!(detail.stats.activity_entries, 1);
        assert!(ws.list().unwrap()[0].last_opened_at.is_some());
    }

    #[test]
    fn create_rejects_invalid_input_without_leaving_files() {
        let (dir, ws) = workspace();
        assert!(matches!(
            ws.create(&new("   ")),
            Err(StoreError::Validation(_))
        ));
        let files = std::fs::read_dir(dir.path().join(INVESTIGATIONS_DIR))
            .unwrap()
            .count();
        assert_eq!(files, 0);
    }

    #[test]
    fn update_changes_file_catalog_and_history() {
        let (_dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        let patch = InvestigationPatch {
            name: Some("ACME Corp".into()),
            opsec_profile: Some(OpsecProfile::Strict),
            ..Default::default()
        };
        let meta = ws.update(id, &patch).unwrap();
        assert_eq!(meta.name, "ACME Corp");
        assert_eq!(ws.list().unwrap()[0].name, "ACME Corp");
        let activity = ws.activity(id, None, 10).unwrap();
        assert_eq!(activity[0].action, "investigation.updated");
        assert!(activity[0].details.contains("strict"));

        // Un cambio sin diferencias no genera historial.
        ws.update(id, &patch).unwrap();
        assert_eq!(ws.activity(id, None, 10).unwrap().len(), 2);
    }

    #[test]
    fn notes_crud_is_audited() {
        let (_dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        let note = ws.add_note(id, "Primera nota").unwrap();
        let edited = ws.update_note(id, note.id, "Nota editada").unwrap();
        assert_eq!(edited.created_at, note.created_at);
        assert_eq!(ws.notes(id).unwrap()[0].body, "Nota editada");
        ws.delete_note(id, note.id).unwrap();
        assert!(ws.notes(id).unwrap().is_empty());
        assert!(matches!(
            ws.delete_note(id, note.id),
            Err(StoreError::NoteNotFound(_))
        ));

        let actions: Vec<_> = ws
            .activity(id, None, 10)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert_eq!(
            actions,
            [
                "note.deleted",
                "note.updated",
                "note.added",
                "investigation.created"
            ]
        );
        assert_eq!(
            ws.verify_activity(id).unwrap(),
            ChainStatus::Valid { entries: 4 }
        );
    }

    #[test]
    fn duplicate_creates_independent_copy_with_valid_history() {
        let (_dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        ws.add_note(id, "Nota original").unwrap();

        let copy = ws.duplicate(id, "ACME (copia)").unwrap();
        assert_ne!(copy.id, id);
        let detail = ws.detail(copy.id, false).unwrap();
        assert_eq!(detail.meta.id, copy.id);
        assert_eq!(detail.meta.name, "ACME (copia)");
        assert_eq!(detail.stats.notes, 1);
        assert_eq!(
            ws.activity(copy.id, None, 1).unwrap()[0].action,
            "investigation.duplicated"
        );
        assert!(matches!(
            ws.verify_activity(copy.id).unwrap(),
            ChainStatus::Valid { .. }
        ));

        // Las copias son independientes.
        ws.add_note(copy.id, "Solo en la copia").unwrap();
        assert_eq!(ws.notes(id).unwrap().len(), 1);
    }

    #[test]
    fn export_then_import_round_trip() {
        let (_dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        ws.add_note(id, "Nota").unwrap();

        let out = tempfile::tempdir().unwrap();
        let exported = out.path().join("acme.ghost");
        ws.export(id, &exported).unwrap();
        assert!(exported.is_file());

        // Reimportar la misma investigación no está permitido mientras exista.
        assert!(matches!(
            ws.import(&exported),
            Err(StoreError::AlreadyExists(_))
        ));

        // En otro espacio de trabajo se importa con su historial intacto.
        let (_dir2, other) = workspace();
        let imported = other.import(&exported).unwrap();
        assert_eq!(imported.id, id);
        assert_eq!(other.notes(id).unwrap().len(), 1);
        let actions: Vec<_> = other
            .activity(id, None, 10)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert_eq!(actions[0], "investigation.imported");
        assert_eq!(actions[1], "investigation.exported");
        assert!(matches!(
            other.verify_activity(id).unwrap(),
            ChainStatus::Valid { .. }
        ));
    }

    #[test]
    fn export_refuses_to_overwrite_the_source() {
        let (dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        let source = dir
            .path()
            .join(INVESTIGATIONS_DIR)
            .join(Workspace::file_name_for(id));
        assert!(matches!(ws.export(id, &source), Err(StoreError::SameFile)));
    }

    #[test]
    fn import_rejects_files_that_are_not_investigations() {
        let (dir, ws) = workspace();
        let text = dir.path().join("notes.ghost");
        std::fs::write(&text, "no soy sqlite").unwrap();
        assert!(matches!(
            ws.import(&text),
            Err(StoreError::IncompatibleFile(_))
        ));

        // Una base de datos SQLite válida pero ajena tampoco se acepta.
        let other_db = dir.path().join("other.ghost");
        rusqlite::Connection::open(&other_db)
            .unwrap()
            .execute_batch("CREATE TABLE t (x INTEGER);")
            .unwrap();
        assert!(matches!(
            ws.import(&other_db),
            Err(StoreError::IncompatibleFile(_))
        ));
    }

    #[test]
    fn delete_removes_file_and_entry() {
        let (dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        ws.delete(id).unwrap();
        assert!(ws.list().unwrap().is_empty());
        let files = std::fs::read_dir(dir.path().join(INVESTIGATIONS_DIR))
            .unwrap()
            .count();
        assert_eq!(files, 0);
        assert!(matches!(ws.detail(id, false), Err(StoreError::NotFound(_))));
    }

    #[test]
    fn missing_file_is_reported_not_hidden() {
        let (dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        let path = dir
            .path()
            .join(INVESTIGATIONS_DIR)
            .join(Workspace::file_name_for(id));
        for file in database_files(&path) {
            let _ = std::fs::remove_file(file);
        }
        assert!(ws.list().unwrap()[0].file_missing);
        assert!(matches!(
            ws.detail(id, false),
            Err(StoreError::FileMissing(_))
        ));
        // Se puede eliminar del catálogo aunque falte el archivo.
        ws.delete(id).unwrap();
        assert!(ws.list().unwrap().is_empty());
    }

    #[test]
    fn provenance_constraints_are_enforced() {
        let (dir, ws) = workspace();
        let id = ws.create(&new("ACME")).unwrap().id;
        let path = dir
            .path()
            .join(INVESTIGATIONS_DIR)
            .join(Workspace::file_name_for(id));
        let conn = rusqlite::Connection::open(path).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();

        let now = "2026-01-01T00:00:00.000Z";
        conn.execute(
            "INSERT INTO entity (id, kind, canonical_value, display_value, first_seen, last_seen)
             VALUES ('e1', 'domain', 'example.com', 'example.com', ?1, ?1),
                    ('e2', 'ip', '192.0.2.1', '192.0.2.1', ?1, ?1)",
            [now],
        )
        .unwrap();
        // Entidades deduplicadas por (kind, canonical_value).
        assert!(conn
            .execute(
                "INSERT INTO entity (id, kind, canonical_value, display_value, first_seen, last_seen)
                 VALUES ('e3', 'domain', 'example.com', 'EXAMPLE.com', ?1, ?1)",
                [now],
            )
            .is_err());
        // Una inferencia sin regla es rechazada.
        assert!(
            conn.execute(
                "INSERT INTO relationship (id, from_id, to_id, kind, status, confidence,
                     first_seen, last_seen)
                 VALUES ('r1', 'e1', 'e2', 'resolves_to', 'inferred', 0.5, ?1, ?1)",
                [now],
            )
            .is_err()
        );
        // La confianza está acotada a [0, 1].
        assert!(
            conn.execute(
                "INSERT INTO relationship (id, from_id, to_id, kind, status, confidence,
                     first_seen, last_seen)
                 VALUES ('r2', 'e1', 'e2', 'resolves_to', 'observed', 1.5, ?1, ?1)",
                [now],
            )
            .is_err()
        );
        // Tipos de entidad abiertos (v3): un tipo nuevo bien formado entra sin migrar…
        conn.execute(
            "INSERT INTO entity (id, kind, canonical_value, display_value, first_seen, last_seen)
             VALUES ('e4', 'phone', '+34600000000', '+34 600 000 000', ?1, ?1)",
            [now],
        )
        .unwrap();
        // …pero un código mal formado se rechaza.
        assert!(conn
            .execute(
                "INSERT INTO entity (id, kind, canonical_value, display_value, first_seen, last_seen)
                 VALUES ('e5', 'Bad Kind', 'x', 'x', ?1, ?1)",
                [now],
            )
            .is_err());
        // Las claves foráneas siguen apuntando a la tabla reconstruida.
        assert!(
            conn.execute(
                "INSERT INTO relationship (id, from_id, to_id, kind, status, confidence,
                     first_seen, last_seen)
                 VALUES ('r3', 'e1', 'missing', 'resolves_to', 'observed', 0.5, ?1, ?1)",
                [now],
            )
            .is_err()
        );
    }
}
