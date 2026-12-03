//! Geolocalización con una base de datos local en formato MMDB (DB-IP Lite).
//!
//! La consulta es local: no sale nada a la red. La ubicación de una IP es aproximada (suele
//! ser la del punto de presencia del proveedor, no la del usuario) y así se refleja en la
//! fiabilidad (C) y la credibilidad (posible).
//!
//! Atribución exigida por la licencia CC BY 4.0: «IP Geolocation by DB-IP» (https://db-ip.com).

use std::net::IpAddr;
use std::path::Path;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use maxminddb::{Reader, geoip2};
use serde_json::{Value, json};

use crate::SourceError;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "dbip_lite",
    name: "DB-IP Lite (local)",
    class: SourceClass::Local,
    reliability: Reliability::C,
    independence_group: "geo_dbip",
    url: "https://db-ip.com/db/lite.php",
};

pub const ATTRIBUTION: &str = "IP Geolocation by DB-IP";
pub const ATTRIBUTION_URL: &str = "https://db-ip.com";

/// Código ISO 3166-1 del país.
pub const COUNTRY: Predicate = Predicate::new("geo.country", None);
pub const REGION: Predicate = Predicate::new("geo.region", None);
pub const CITY: Predicate = Predicate::new("geo.city", None);
/// `latitud,longitud` (aproximadas).
pub const COORDINATES: Predicate = Predicate::new("geo.coordinates", None);
pub const CONTINENT: Predicate = Predicate::new("geo.continent", None);

const METHOD: &str = "mmdb-lookup";

/// Base de datos cargada en memoria (sin mapear el archivo: no queda bloqueado en Windows y
/// puede sustituirse mientras la aplicación está abierta).
#[derive(Debug)]
pub struct GeoDatabase {
    reader: Reader<Vec<u8>>,
    /// Tipo declarado en los metadatos (p. ej. `DBIP-City-Lite`).
    pub database_type: String,
    /// Fecha de construcción, RFC 3339.
    pub build_date: String,
}

impl GeoDatabase {
    pub fn open(path: &Path) -> Result<Self, SourceError> {
        let reader = Reader::open_readfile(path)
            .map_err(|e| SourceError::Parse(format!("base de geolocalización no válida: {e}")))?;
        Self::from_reader(reader)
    }

    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, SourceError> {
        let reader = Reader::from_source(bytes)
            .map_err(|e| SourceError::Parse(format!("base de geolocalización no válida: {e}")))?;
        Self::from_reader(reader)
    }

    fn from_reader(reader: Reader<Vec<u8>>) -> Result<Self, SourceError> {
        let metadata = reader.metadata();
        let database_type = metadata.database_type.clone();
        let lower = database_type.to_ascii_lowercase();
        if !lower.contains("city") && !lower.contains("country") {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "la base «{database_type}» no es de geolocalización (City o Country)",
                "the “{database_type}” database is not a geolocation one (City or Country)"
            )));
        }
        let build_date = i64::try_from(metadata.build_epoch)
            .ok()
            .and_then(|epoch| time::OffsetDateTime::from_unix_timestamp(epoch).ok())
            .and_then(|t| {
                t.format(&time::format_description::well_known::Rfc3339)
                    .ok()
            })
            .unwrap_or_default();
        Ok(Self {
            reader,
            database_type,
            build_date,
        })
    }

    pub fn lookup(&self, ip: IpAddr, observed_at: &str) -> Result<SourceOutcome, SourceError> {
        let invalid = |e: maxminddb::MaxMindDbError| SourceError::Parse(e.to_string());
        let result = self.reader.lookup(ip).map_err(invalid)?;
        let record = result.decode::<geoip2::City>().map_err(invalid)?;
        let network = result.network().ok().map(|n| n.to_string());
        let record_json = serde_json::to_value(&record).unwrap_or(Value::Null);
        let body = serde_json::to_vec_pretty(&json!({
            "database": self.database_type,
            "build": self.build_date,
            "network": network,
            "record": record_json,
            "attribution": format!("{ATTRIBUTION} ({ATTRIBUTION_URL})"),
        }))
        .unwrap_or_default();
        let mut outcome = SourceOutcome {
            source: SOURCE,
            artifacts: vec![ArtifactDraft {
                fetched_at: observed_at.to_owned(),
                request_summary: format!(
                    "consulta local de {ip} en {} ({})",
                    self.database_type, self.build_date
                ),
                media_type: "application/json".into(),
                body,
            }],
            observations: Vec::new(),
            warnings: Vec::new(),
            notes: Vec::new(),
        };
        let Some(record) = record else {
            outcome.notes.push(ghost_core::tr!(
                "La base de geolocalización no tiene datos de {ip}.",
                "The geolocation database has no data for {ip}."
            ));
            return Ok(outcome);
        };

        let subject = EntityRef::from_ip(ip);
        let qualifiers = json!({ "database": self.database_type, "build": self.build_date,
                                 "network": network, "approximate": true });
        let mut push = |predicate: Predicate, value: Option<String>| {
            if let Some(value) = value.filter(|v| !v.trim().is_empty()) {
                outcome.observations.push(ObservationDraft {
                    subject: subject.clone(),
                    predicate,
                    object: ObservationObject::Literal(value),
                    observed_at: observed_at.to_owned(),
                    method: METHOD,
                    credibility: Credibility::POSSIBLE,
                    transformations: vec![],
                    qualifiers: qualifiers.clone(),
                    artifact: Some(0),
                });
            }
        };
        push(CONTINENT, record.continent.code.map(str::to_owned));
        push(
            COUNTRY,
            record.country.iso_code.map(str::to_ascii_uppercase),
        );
        push(
            REGION,
            record
                .subdivisions
                .first()
                .and_then(|s| s.names.english)
                .map(str::to_owned),
        );
        push(CITY, record.city.names.english.map(str::to_owned));
        if let (Some(lat), Some(lon)) = (record.location.latitude, record.location.longitude) {
            push(COORDINATES, Some(format!("{lat:.4},{lon:.4}")));
        }
        Ok(outcome)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_files_that_are_not_mmdb() {
        assert!(GeoDatabase::from_bytes(b"not a database".to_vec()).is_err());
    }
}
