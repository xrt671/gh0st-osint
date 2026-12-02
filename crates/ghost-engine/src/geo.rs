//! Base de geolocalización local (DB-IP Lite, CC BY 4.0): descarga, importación y carga.
//!
//! - Se guarda en `<datos>/geo/`. `current.json` indica qué archivo está en uso.
//! - Cada instalación usa un archivo nuevo y después se borra el anterior: una instalación que
//!   falla a medias nunca deja la base en uso corrupta.
//! - Se carga en memoria la primera vez que se necesita y se conserva mientras la aplicación
//!   está abierta.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use flate2::write::GzDecoder;
use ghost_net::{CancellationToken, NetError, RequestSpec};
use ghost_sources::geo::{ATTRIBUTION, ATTRIBUTION_URL, GeoDatabase};
use serde::{Deserialize, Serialize};

use crate::{Engine, EngineError};

const DIR: &str = "geo";
const CURRENT: &str = "current.json";
const EDITION: &str = "dbip-city-lite";
const DOWNLOAD_BASE: &str = "https://download.db-ip.com/free";
/// Límite del archivo comprimido y del descomprimido (la edición City Lite ronda 130 MB).
const MAX_DOWNLOAD: usize = 300 * 1024 * 1024;
const MAX_DECOMPRESSED: u64 = 1024 * 1024 * 1024;

/// Estado de la base de geolocalización, para Ajustes y para la vista de IP.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct GeoDbStatus {
    pub installed: bool,
    /// Tipo declarado por la base (p. ej. `DBIP-City-Lite`).
    pub database_type: Option<String>,
    /// Fecha de construcción de la base (RFC 3339).
    pub build_date: Option<String>,
    pub installed_at: Option<String>,
    /// `download` o `import`.
    pub origin: Option<String>,
    /// Publicación mensual descargada (`2026-11`).
    pub release: Option<String>,
    pub size_bytes: Option<f64>,
    pub attribution: String,
    pub attribution_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Current {
    file: String,
    origin: String,
    release: Option<String>,
    installed_at: String,
    database_type: String,
    build_date: String,
}

/// Escritor que corta al superar `max` bytes (protege contra bombas de descompresión).
struct Limited<W> {
    inner: W,
    written: u64,
    max: u64,
}

impl<W: Write> Write for Limited<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.written += buf.len() as u64;
        if self.written > self.max {
            return Err(std::io::Error::other(
                "la base descomprimida supera el tamaño máximo",
            ));
        }
        self.inner.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn geo_error(context: &str, error: impl std::fmt::Display) -> EngineError {
    EngineError::GeoDatabase(format!("{context}: {error}"))
}

/// Publicaciones mensuales a probar: la del mes actual y, si aún no existe, la anterior.
fn candidate_releases(now: &str) -> Vec<String> {
    let year: i32 = now.get(0..4).and_then(|y| y.parse().ok()).unwrap_or(2026);
    let month: u32 = now.get(5..7).and_then(|m| m.parse().ok()).unwrap_or(1);
    let (prev_year, prev_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };
    vec![
        format!("{year:04}-{month:02}"),
        format!("{prev_year:04}-{prev_month:02}"),
    ]
}

impl Engine {
    fn geo_dir(&self) -> PathBuf {
        self.workspace.root().join(DIR)
    }

    fn read_current(&self) -> Option<Current> {
        let text = std::fs::read_to_string(self.geo_dir().join(CURRENT)).ok()?;
        let current: Current = serde_json::from_str(&text).ok()?;
        // Solo nombres simples: `current.json` no puede apuntar fuera del directorio.
        let simple = Path::new(&current.file)
            .file_name()
            .is_some_and(|n| n == current.file.as_str());
        simple.then_some(current)
    }

    pub fn geo_status(&self) -> GeoDbStatus {
        let current = self.read_current();
        let size = current.as_ref().and_then(|c| {
            std::fs::metadata(self.geo_dir().join(&c.file))
                .ok()
                .map(|m| m.len() as f64)
        });
        let installed = size.is_some();
        let current = current.filter(|_| installed);
        GeoDbStatus {
            installed,
            database_type: current.as_ref().map(|c| c.database_type.clone()),
            build_date: current.as_ref().map(|c| c.build_date.clone()),
            installed_at: current.as_ref().map(|c| c.installed_at.clone()),
            origin: current.as_ref().map(|c| c.origin.clone()),
            release: current.as_ref().and_then(|c| c.release.clone()),
            size_bytes: size,
            attribution: ATTRIBUTION.to_owned(),
            attribution_url: ATTRIBUTION_URL.to_owned(),
        }
    }

    fn cached_geo(&self) -> Option<Arc<GeoDatabase>> {
        self.geo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_cached_geo(&self, db: Option<Arc<GeoDatabase>>) {
        *self
            .geo
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = db;
    }

    /// Base instalada, cargándola si hace falta. `None` si no hay ninguna.
    pub(crate) async fn geo_database(&self) -> Result<Option<Arc<GeoDatabase>>, EngineError> {
        if let Some(db) = self.cached_geo() {
            return Ok(Some(db));
        }
        let Some(current) = self.read_current() else {
            return Ok(None);
        };
        let path = self.geo_dir().join(&current.file);
        if !path.exists() {
            return Ok(None);
        }
        let db = tokio::task::spawn_blocking(move || GeoDatabase::open(&path))
            .await
            .map_err(|e| EngineError::Internal(e.to_string()))?
            .map_err(|e| geo_error("no se pudo cargar", e))?;
        let db = Arc::new(db);
        self.set_cached_geo(Some(Arc::clone(&db)));
        tracing::info!(
            database = db.database_type,
            build = db.build_date,
            "geolocalización cargada"
        );
        Ok(Some(db))
    }

    /// Descarga la última publicación de DB-IP City Lite a través de la red configurada.
    pub async fn download_geo_database(&self) -> Result<GeoDbStatus, EngineError> {
        let _guard = self.geo_install.lock().await;
        let dir = self.geo_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|e| geo_error("no se pudo crear el directorio", e))?;
        let net = self.net();
        let cancel = CancellationToken::new();
        let mut last_error = None;
        for release in candidate_releases(&ghost_net::now()) {
            let url = format!("{DOWNLOAD_BASE}/{EDITION}-{release}.mmdb.gz");
            let part = dir.join(format!("download-{}.part", uuid::Uuid::now_v7()));
            let file = std::fs::File::create(&part)
                .map_err(|e| geo_error("no se pudo crear el archivo temporal", e))?;
            let mut sink = GzDecoder::new(Limited {
                inner: std::io::BufWriter::new(file),
                written: 0,
                max: MAX_DECOMPRESSED,
            });
            let spec = RequestSpec {
                accept: "application/gzip, application/octet-stream, */*",
                max_bytes: MAX_DOWNLOAD,
                timeout: Duration::from_secs(30 * 60),
                ..RequestSpec::get("dbip", &url)
            };
            tracing::info!(%url, "descargando base de geolocalización");
            let downloaded = net.download(&spec, &mut sink, &cancel).await;
            let finished = sink.finish().and_then(|mut limited| limited.inner.flush());
            match (downloaded, finished) {
                (Ok(_), Ok(())) => {
                    return self.install(&part, "download", Some(release)).await;
                }
                (Err(NetError::Http { status: 404 }), _) => {
                    let _ = std::fs::remove_file(&part);
                    last_error = Some(format!("{release} aún no publicada"));
                }
                (Err(error), _) => {
                    let _ = std::fs::remove_file(&part);
                    return Err(EngineError::Net(error));
                }
                (Ok(_), Err(error)) => {
                    let _ = std::fs::remove_file(&part);
                    return Err(geo_error("archivo descargado no válido", error));
                }
            }
        }
        Err(geo_error(
            "no hay publicaciones disponibles",
            last_error.unwrap_or_default(),
        ))
    }

    /// Importa una base MMDB elegida por el usuario (p. ej. descargada a mano).
    pub async fn import_geo_database(&self, source: PathBuf) -> Result<GeoDbStatus, EngineError> {
        let _guard = self.geo_install.lock().await;
        let dir = self.geo_dir();
        std::fs::create_dir_all(&dir)
            .map_err(|e| geo_error("no se pudo crear el directorio", e))?;
        let part = dir.join(format!("import-{}.part", uuid::Uuid::now_v7()));
        std::fs::copy(&source, &part).map_err(|e| geo_error("no se pudo copiar el archivo", e))?;
        self.install(&part, "import", None).await
    }

    /// Valida el archivo temporal, lo pone en uso y retira el anterior.
    async fn install(
        &self,
        part: &Path,
        origin: &str,
        release: Option<String>,
    ) -> Result<GeoDbStatus, EngineError> {
        let path = part.to_path_buf();
        let opened = tokio::task::spawn_blocking(move || GeoDatabase::open(&path))
            .await
            .map_err(|e| EngineError::Internal(e.to_string()))?;
        let db = match opened {
            Ok(db) => db,
            Err(error) => {
                let _ = std::fs::remove_file(part);
                return Err(geo_error(
                    "el archivo no es una base de geolocalización válida",
                    error,
                ));
            }
        };
        let dir = self.geo_dir();
        let file = match &release {
            Some(release) => format!("{EDITION}-{release}-{}.mmdb", uuid::Uuid::now_v7()),
            None => format!("imported-{}.mmdb", uuid::Uuid::now_v7()),
        };
        std::fs::rename(part, dir.join(&file))
            .map_err(|e| geo_error("no se pudo instalar la base", e))?;
        let current = Current {
            file: file.clone(),
            origin: origin.to_owned(),
            release,
            installed_at: ghost_net::now(),
            database_type: db.database_type.clone(),
            build_date: db.build_date.clone(),
        };
        let json = serde_json::to_vec_pretty(&current).map_err(|e| geo_error("estado", e))?;
        let tmp = dir.join(format!("{CURRENT}.tmp"));
        std::fs::write(&tmp, json).map_err(|e| geo_error("no se pudo guardar el estado", e))?;
        std::fs::rename(&tmp, dir.join(CURRENT))
            .map_err(|e| geo_error("no se pudo guardar el estado", e))?;
        tracing::info!(
            database = db.database_type,
            build = db.build_date,
            origin,
            "base de geolocalización instalada"
        );
        self.set_cached_geo(Some(Arc::new(db)));

        // Retira bases anteriores y restos de instalaciones fallidas.
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                let stale = (name.ends_with(".mmdb") && name != file) || name.ends_with(".part");
                if stale {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
        Ok(self.geo_status())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releases_roll_back_one_month() {
        assert_eq!(
            candidate_releases("2026-12-01T00:00:00Z"),
            ["2026-12", "2026-11"]
        );
        assert_eq!(
            candidate_releases("2027-01-01T00:00:00Z"),
            ["2027-01", "2026-12"]
        );
    }

    #[test]
    fn decompression_is_bounded() {
        let mut limited = Limited {
            inner: Vec::new(),
            written: 0,
            max: 4,
        };
        assert!(limited.write_all(b"1234").is_ok());
        assert!(limited.write_all(b"5").is_err());
    }
}
