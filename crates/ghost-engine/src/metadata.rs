//! Módulo Metadata Intelligence: metadatos de archivos locales.
//!
//! El archivo se abre en solo lectura, se calculan sus hashes (MD5, SHA-1, SHA-256) y se
//! extraen sus metadatos en memoria. No se modifica, no se ejecuta, no se copia a la
//! investigación y no se guarda su ruta (solo el nombre). Todo es local: ninguna clase OPSEC
//! lo bloquea.

use std::fs::File;
use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ghost_core::InvestigationId;
use ghost_metadata::{Hashes, Limits, Report};
use ghost_sources::metadata;
use ghost_store::RunStatus;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::jobs::{JobEvent, JobSummary, Step};
use crate::runner::{Emit, step, with_source};
use crate::{Engine, EngineError};

pub const MODULE: &str = "metadata";
/// Archivos por lote.
pub const MAX_FILES: usize = 50;

/// Resultado de analizar un archivo del lote.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct MetadataFileResult {
    /// Nombre del archivo, sin ruta.
    pub name: String,
    /// SHA-256 (identifica el documento), si se pudo leer.
    pub sha256: Option<String>,
    pub status: Option<RunStatus>,
    /// Código del error: `not_a_file`, `unreadable`, `storage`, `internal`.
    pub error: Option<String>,
}

/// Progreso de un lote: se emite antes de analizar cada archivo.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct MetadataProgress {
    pub index: u32,
    pub total: u32,
    pub name: String,
}

/// Argumento con el que el ejecutable arranca en modo «worker» de metadatos.
pub const WORKER_ARG: &str = "--gh0st-metadata-worker";
/// Tiempo máximo de análisis de un archivo en el subproceso.
const WORKER_TIMEOUT: Duration = Duration::from_secs(30);
/// Tamaño máximo de la respuesta del subproceso.
const MAX_WORKER_OUTPUT: u64 = 64 * 1024 * 1024;

/// Cabecera que precede al contenido del archivo en la entrada del worker.
#[derive(Debug, Serialize, Deserialize)]
struct WorkerHeader {
    size: u64,
    hashes: Hashes,
}

/// Punto de entrada del modo worker: lee una cabecera JSON en la primera línea y el contenido
/// del archivo, analiza y escribe el informe en JSON. El proceso no toca la red, el disco ni la
/// investigación: solo stdin y stdout. Devuelve el código de salida.
pub fn metadata_worker_main() -> i32 {
    let mut input = std::io::stdin().lock();
    let mut header = String::new();
    if input.read_line(&mut header).is_err() {
        return 2;
    }
    let Ok(header) = serde_json::from_str::<WorkerHeader>(&header) else {
        return 2;
    };
    let limits = Limits::default();
    let mut bytes = Vec::new();
    if input
        .take(limits.max_parse_bytes + 1)
        .read_to_end(&mut bytes)
        .is_err()
    {
        return 2;
    }
    let report = ghost_metadata::analyze(&bytes, header.size, header.hashes, &limits);
    let mut out = std::io::stdout().lock();
    if serde_json::to_writer(&mut out, &report).is_err() || out.flush().is_err() {
        return 3;
    }
    0
}

/// Analiza en un subproceso: un parser que se cuelga o se cae no afecta a la aplicación.
fn analyze_isolated(
    worker: &Path,
    bytes: Vec<u8>,
    size: u64,
    hashes: Hashes,
) -> Result<Report, &'static str> {
    let mut child = Command::new(worker)
        .arg(WORKER_ARG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "internal")?;
    let header = serde_json::to_vec(&WorkerHeader { size, hashes }).map_err(|_| "internal")?;
    let mut stdin = child.stdin.take().ok_or("internal")?;
    // Escritura y lectura en hilos aparte: si el worker deja de leer, no bloquea al padre.
    let writer = std::thread::spawn(move || {
        let _ = stdin
            .write_all(&header)
            .and_then(|()| {
                stdin.write_all(
                    b"
",
                )
            })
            .and_then(|()| stdin.write_all(&bytes));
    });
    let stdout = child.stdout.take().ok_or("internal")?;
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = stdout.take(MAX_WORKER_OUTPUT + 1).read_to_end(&mut out);
        out
    });
    let started = Instant::now();
    let deadline = started + WORKER_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                tracing::warn!("metadatos: análisis detenido por tiempo");
                return Err("timeout");
            }
        }
    };
    let _ = writer.join();
    let output = reader.join().map_err(|_| "internal")?;
    if !status.success() || output.len() as u64 > MAX_WORKER_OUTPUT {
        tracing::warn!(?status, "metadatos: el subproceso de análisis falló");
        return Err("parser_crashed");
    }
    tracing::info!(
        bytes = size,
        elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        "metadatos analizados en un subproceso aislado"
    );
    serde_json::from_slice(&output).map_err(|_| "parser_crashed")
}

/// Lee, identifica y analiza un archivo (operación bloqueante). Con `worker`, el análisis se
/// hace en un subproceso aislado; si no, en este proceso con `catch_unwind`.
fn read_and_analyze(
    path: &Path,
    limits: &Limits,
    worker: Option<&Path>,
) -> Result<Report, &'static str> {
    let mut file = File::open(path).map_err(|_| "unreadable")?;
    let meta = file.metadata().map_err(|_| "unreadable")?;
    if !meta.is_file() {
        return Err("not_a_file");
    }
    let (hashes, size) = ghost_metadata::hash_reader(&mut file).map_err(|_| "unreadable")?;
    let bytes = if size <= limits.max_parse_bytes {
        file.seek(SeekFrom::Start(0)).map_err(|_| "unreadable")?;
        let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(0));
        file.take(limits.max_parse_bytes + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "unreadable")?;
        bytes
    } else {
        Vec::new()
    };
    if let Some(worker) = worker {
        return analyze_isolated(worker, bytes, size, hashes);
    }
    // Los parsers ya se aíslan uno a uno; esto cubre la detección del formato.
    catch_unwind(AssertUnwindSafe(|| {
        ghost_metadata::analyze(&bytes, size, hashes, limits)
    }))
    .map_err(|_| "internal")
}

impl Engine {
    /// Analiza un archivo y guarda sus metadatos en la investigación.
    pub async fn analyze_file(
        &self,
        investigation: InvestigationId,
        path: PathBuf,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, (String, EngineError)> {
        let name = metadata::safe_file_name(
            &path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        let fail = |code: &str, error: EngineError| (code.to_owned(), error);
        let worker = self.metadata_worker.clone();
        let report = tokio::task::spawn_blocking(move || {
            read_and_analyze(&path, &Limits::default(), worker.as_deref())
        })
        .await
        .map_err(|e| fail("internal", EngineError::Internal(e.to_string())))?
        .map_err(|code| fail(code, EngineError::Internal(code.to_owned())))?;
        let document = metadata::document(&report, &name)
            .ok_or_else(|| fail("internal", EngineError::Internal("hash no válido".into())))?;
        let params =
            json!({ "fileName": name, "size": report.size, "format": report.format.as_str() });
        let emit: Emit = Arc::new(emit);
        self.run_job(
            investigation,
            MODULE,
            document,
            params,
            emit,
            |ctx| async move {
                let report = step(
                    Arc::clone(&ctx),
                    Step::FileMetadata,
                    metadata::SOURCE.class,
                    true,
                    |c| async move {
                        let outcome = metadata::outcome(&report, &name, &ghost_net::now());
                        with_source(&c, Step::FileMetadata, metadata::SOURCE, async {
                            Ok(outcome)
                        })
                        .await
                    },
                )
                .await;
                vec![report]
            },
        )
        .await
        .map_err(|e| fail("storage", e))
    }

    /// Analiza un lote de archivos elegidos por el usuario, uno tras otro. Un archivo que falla
    /// no detiene el resto.
    pub async fn analyze_files(
        &self,
        investigation: InvestigationId,
        paths: Vec<PathBuf>,
        progress: impl Fn(MetadataProgress) + Send + Sync,
    ) -> Result<Vec<MetadataFileResult>, EngineError> {
        if paths.len() > MAX_FILES {
            return Err(EngineError::TooManyFiles(MAX_FILES));
        }
        let total = u32::try_from(paths.len()).unwrap_or(u32::MAX);
        let mut results = Vec::with_capacity(paths.len());
        for (index, path) in paths.into_iter().enumerate() {
            let name = metadata::safe_file_name(
                &path
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
            );
            progress(MetadataProgress {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                total,
                name: name.clone(),
            });
            let result = match self.analyze_file(investigation, path, |_| {}).await {
                Ok(summary) => MetadataFileResult {
                    name,
                    sha256: Some(summary.target),
                    status: Some(summary.status),
                    error: None,
                },
                Err((code, error)) => {
                    tracing::warn!(%error, code, "metadatos: archivo no analizado");
                    MetadataFileResult {
                        name,
                        sha256: None,
                        status: None,
                        error: Some(code),
                    }
                }
            };
            results.push(result);
        }
        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use ghost_core::{NewInvestigation, OpsecProfile};
    use ghost_store::Workspace;

    use super::*;

    #[tokio::test]
    async fn analyzes_files_even_with_strict_profile_and_reports_failures() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
        let id = ws
            .create(&NewInvestigation {
                name: "Docs".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Strict,
            })
            .unwrap()
            .id;
        let engine = Engine::new(ws, "GH0ST-test").unwrap();

        let pdf = dir.path().join("informe final.pdf");
        let mut file = File::create(&pdf).unwrap();
        file.write_all(
            b"%PDF-1.7\n2 0 obj\n<< /Author (Ana) /Producer (Microsoft Word) /Company (ACME) >>\nendobj\n\
              trailer\n<< /Info 2 0 R >>\n%%EOF\n",
        )
        .unwrap();
        drop(file);
        let before = std::fs::read(&pdf).unwrap();

        let seen = std::sync::Mutex::new(Vec::new());
        let results = engine
            .analyze_files(
                id,
                vec![
                    pdf.clone(),
                    dir.path().join("no-existe.pdf"),
                    dir.path().to_path_buf(),
                ],
                |p| seen.lock().unwrap().push(p.name),
            )
            .await
            .unwrap();
        assert_eq!(seen.into_inner().unwrap().len(), 3);
        assert_eq!(results[0].status, Some(RunStatus::Ok));
        assert_eq!(results[1].error.as_deref(), Some("unreadable"));
        assert!(results[2].error.is_some());
        // El archivo no se modifica.
        assert_eq!(std::fs::read(&pdf).unwrap(), before);

        let sha = results[0].sha256.clone().unwrap();
        let view = engine.workspace().metadata_view(id, &sha).unwrap();
        let value = |p: &str| {
            view.metadata
                .iter()
                .find(|f| f.predicate == p)
                .map(|f| f.value.clone())
        };
        assert_eq!(value("metadata.author").as_deref(), Some("Ana"));
        assert_eq!(value("metadata.organization").as_deref(), Some("ACME"));
        assert!(
            view.file
                .iter()
                .any(|f| f.predicate == "file.name" && f.value == "informe final.pdf")
        );
        // La ruta del analista no se guarda en ningún sitio de la investigación.
        let graph = engine.workspace().graph(id, 1000).unwrap();
        let tmp = dir.path().to_string_lossy().to_string();
        assert!(graph.nodes.iter().all(|n| !n.label.contains(&tmp)));
    }

    #[tokio::test]
    async fn batches_are_limited() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
        let engine = Engine::new(ws, "GH0ST-test").unwrap();
        let paths = vec![PathBuf::from("x"); MAX_FILES + 1];
        assert!(matches!(
            engine
                .analyze_files(InvestigationId::new(), paths, |_| {})
                .await,
            Err(EngineError::TooManyFiles(_))
        ));
    }
}
