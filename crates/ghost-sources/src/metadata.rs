//! Metadatos de un archivo local (sin red): convierte el informe de `ghost-metadata` en
//! observaciones sobre la entidad `document`.
//!
//! El artefacto 0 describe el archivo (nombre sin ruta, tamaño, tipo y hashes); los siguientes
//! son los bloques de metadatos originales (EXIF, XMP, `docProps/core.xml`…). El archivo en sí
//! no se copia a la investigación.

use std::net::IpAddr;

use ghost_core::EntityRef;
use ghost_core::ip::{IpScope, ip_scope};
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_metadata::{FindingKind, Report, Role};
use serde_json::json;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "file_metadata",
    name: "Metadatos del archivo (local)",
    class: SourceClass::Local,
    reliability: Reliability::A,
    independence_group: "local_file",
    url: "",
};

pub const NAME: Predicate = Predicate::new("file.name", None);
pub const SIZE: Predicate = Predicate::new("file.size", None);
pub const FORMAT: Predicate = Predicate::new("file.format", None);
pub const MEDIA_TYPE: Predicate = Predicate::new("file.media_type", None);
pub const MD5: Predicate = Predicate::new("file.md5", None);
pub const SHA1: Predicate = Predicate::new("file.sha1", None);
pub const SHA256: Predicate = Predicate::new("file.sha256", None);
/// Hecho del formato (versión de PDF, cifrado, revisiones incrementales). Calificador `key`.
pub const PROPERTY: Predicate = Predicate::new("file.property", None);
/// Campo sin significado conocido. Calificador `key` con su nombre original.
pub const FIELD: Predicate = Predicate::new("metadata.field", None);
pub const GPS: Predicate = Predicate::new("metadata.gps", None);
/// Información sensible detectada: un predicado por tipo, para que el mismo valor con dos
/// significados (una persona y un usuario del sistema llamados igual) no se confunda.
pub const fn finding_predicate(kind: FindingKind) -> Predicate {
    match kind {
        FindingKind::Person => Predicate::new("metadata.finding.person", None),
        FindingKind::Email => Predicate::new("metadata.finding.email", None),
        FindingKind::Username => Predicate::new("metadata.finding.username", None),
        FindingKind::LocalPath => Predicate::new("metadata.finding.local_path", None),
        FindingKind::NetworkPath => Predicate::new("metadata.finding.network_path", None),
        FindingKind::Url => Predicate::new("metadata.finding.url", None),
        FindingKind::Location => Predicate::new("metadata.finding.location", None),
        FindingKind::Serial => Predicate::new("metadata.finding.serial", None),
    }
}
/// Organización declarada (`Company` de Office).
pub const ORGANIZATION: Predicate = Predicate::new("metadata.organization", Some("attributed_to"));
pub const MENTIONS_EMAIL: Predicate = Predicate::new("metadata.mentions_email", Some("mentions"));
pub const MENTIONS_DOMAIN: Predicate = Predicate::new("metadata.mentions_domain", Some("mentions"));
pub const MENTIONS_IP: Predicate = Predicate::new("metadata.mentions_ip", Some("mentions"));

/// Predicado de cada papel conocido (`metadata.author`, `metadata.software`…).
pub const fn role_predicate(role: Role) -> Predicate {
    match role {
        Role::Author => Predicate::new("metadata.author", None),
        Role::LastEditor => Predicate::new("metadata.last_editor", None),
        Role::Person => Predicate::new("metadata.person", None),
        Role::Software => Predicate::new("metadata.software", None),
        Role::Organization => ORGANIZATION,
        Role::Created => Predicate::new("metadata.created", None),
        Role::Modified => Predicate::new("metadata.modified", None),
        Role::Title => Predicate::new("metadata.title", None),
        Role::Subject => Predicate::new("metadata.subject", None),
        Role::Keywords => Predicate::new("metadata.keywords", None),
        Role::Device => Predicate::new("metadata.device", None),
        Role::Serial => Predicate::new("metadata.serial", None),
        Role::Template => Predicate::new("metadata.template", None),
        Role::ExternalLink => Predicate::new("metadata.external_link", None),
    }
}

const METHOD: &str = "file-metadata";

/// Nombre de archivo apto para guardar: sin ruta, sin caracteres de control, recortado.
pub fn safe_file_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let clean: String = base.chars().filter(|c| !c.is_control()).take(255).collect();
    let clean = clean.trim().to_owned();
    if clean.is_empty() {
        "(sin nombre)".into()
    } else {
        clean
    }
}

/// Entidad del archivo.
pub fn document(report: &Report, file_name: &str) -> Option<EntityRef> {
    EntityRef::document(&report.hashes.sha256, Some(file_name)).ok()
}

pub fn outcome(report: &Report, file_name: &str, observed_at: &str) -> SourceOutcome {
    let file_name = safe_file_name(file_name);
    let Some(doc) = document(report, &file_name) else {
        return SourceOutcome {
            source: SOURCE,
            artifacts: Vec::new(),
            observations: Vec::new(),
            warnings: vec!["hash SHA-256 no válido".into()],
            notes: Vec::new(),
        };
    };

    let descriptor = json!({
        "name": file_name,
        "size": report.size,
        "format": report.format.as_str(),
        "mediaType": report.format.media_type(),
        "md5": report.hashes.md5,
        "sha1": report.hashes.sha1,
        "sha256": report.hashes.sha256,
        "properties": report.properties,
        "warnings": report.warnings,
        "findings": report.findings,
    });
    let mut artifacts = vec![ArtifactDraft {
        fetched_at: observed_at.to_owned(),
        request_summary: format!("Archivo local «{file_name}» (no se guarda su ruta)"),
        media_type: "application/json".into(),
        body: serde_json::to_vec_pretty(&descriptor).unwrap_or_default(),
    }];
    for segment in &report.segments {
        artifacts.push(ArtifactDraft {
            fetched_at: observed_at.to_owned(),
            request_summary: format!(
                "«{file_name}»: {}{}",
                segment.name,
                if segment.truncated {
                    " (recortado)"
                } else {
                    ""
                }
            ),
            media_type: segment.media_type.to_owned(),
            body: segment.bytes.clone(),
        });
    }

    let mut observations = Vec::new();
    let mut add = |predicate: Predicate,
                   object: ObservationObject,
                   credibility: Credibility,
                   qualifiers: serde_json::Value,
                   artifact: usize,
                   transformations: Vec<&'static str>| {
        observations.push(ObservationDraft {
            subject: doc.clone(),
            predicate,
            object,
            observed_at: observed_at.to_owned(),
            method: METHOD,
            credibility,
            transformations,
            qualifiers,
            artifact: Some(artifact),
        });
    };
    let literal = |v: &str| ObservationObject::Literal(v.to_owned());

    for (predicate, value) in [
        (NAME, file_name.clone()),
        (SIZE, report.size.to_string()),
        (FORMAT, report.format.as_str().to_owned()),
        (MEDIA_TYPE, report.format.media_type().to_owned()),
        (MD5, report.hashes.md5.clone()),
        (SHA1, report.hashes.sha1.clone()),
        (SHA256, report.hashes.sha256.clone()),
    ] {
        add(
            predicate,
            literal(&value),
            Credibility::CONFIRMED,
            json!({}),
            0,
            vec![],
        );
    }
    for (key, value) in &report.properties {
        add(
            PROPERTY,
            literal(value),
            Credibility::CONFIRMED,
            json!({ "key": key }),
            0,
            vec![],
        );
    }

    // Lo que el archivo declara de sí mismo se puede falsificar: credibilidad «probable».
    for field in &report.fields {
        let segment = report.segments.get(field.segment).map(|s| s.name.as_str());
        let mut qualifiers = json!({ "key": field.key, "segment": segment });
        if let Some(normalized) = &field.normalized {
            qualifiers["normalized"] = json!(normalized);
        }
        let artifact = field.segment + 1;
        match field.role {
            Some(Role::Organization) => match EntityRef::organization(&field.value) {
                Ok(org) => add(
                    ORGANIZATION,
                    ObservationObject::Entity(org),
                    Credibility::PROBABLE,
                    qualifiers,
                    artifact,
                    vec!["whitespace-normalize"],
                ),
                Err(_) => add(
                    FIELD,
                    literal(&field.value),
                    Credibility::PROBABLE,
                    qualifiers,
                    artifact,
                    vec![],
                ),
            },
            Some(role) => add(
                role_predicate(role),
                literal(&field.value),
                Credibility::PROBABLE,
                qualifiers,
                artifact,
                vec![],
            ),
            None => add(
                FIELD,
                literal(&field.value),
                Credibility::PROBABLE,
                qualifiers,
                artifact,
                vec![],
            ),
        }
    }

    let exif_artifact = report
        .segments
        .iter()
        .position(|s| s.name == "exif")
        .map_or(0, |i| i + 1);
    if let Some(gps) = report.gps {
        add(
            GPS,
            literal(&format!("{:.6}, {:.6}", gps.latitude, gps.longitude)),
            Credibility::PROBABLE,
            json!({ "latitude": gps.latitude, "longitude": gps.longitude, "altitude": gps.altitude }),
            exif_artifact,
            vec!["dms-to-decimal"],
        );
    }

    let mut notes = Vec::new();
    for finding in &report.findings {
        let artifact = report
            .fields
            .iter()
            .find(|f| f.key == finding.key)
            .map_or(exif_artifact, |f| f.segment + 1);
        add(
            finding_predicate(finding.kind),
            literal(&finding.value),
            Credibility::PROBABLE,
            json!({ "kind": finding.kind.as_str(), "key": finding.key, "detail": finding.detail }),
            artifact,
            vec!["pattern-match"],
        );
        // Entidades mencionadas: entran en el grafo para correlacionarlas con otros módulos.
        let mention = match finding.kind {
            FindingKind::Email => EntityRef::email(&finding.value)
                .ok()
                .map(|e| (MENTIONS_EMAIL, e)),
            FindingKind::Url | FindingKind::NetworkPath => {
                finding
                    .detail
                    .as_deref()
                    .and_then(|host| match host.parse::<IpAddr>() {
                        Ok(ip) if ip_scope(ip) == IpScope::Public => {
                            Some((MENTIONS_IP, EntityRef::from_ip(ip)))
                        }
                        Ok(_) => None,
                        Err(_) => EntityRef::domain(host).ok().map(|d| (MENTIONS_DOMAIN, d)),
                    })
            }
            _ => None,
        };
        if let Some((predicate, entity)) = mention {
            add(
                predicate,
                ObservationObject::Entity(entity),
                Credibility::POSSIBLE,
                json!({ "key": finding.key, "in": finding.value }),
                artifact,
                vec!["pattern-match", "canonicalize"],
            );
        } else if matches!(finding.kind, FindingKind::NetworkPath)
            && let Some(host) = &finding.detail
        {
            notes.push(ghost_core::tr!(
                "Servidor interno sin dominio público: {host}",
                "Internal server without a public domain: {host}"
            ));
        }
    }

    SourceOutcome {
        source: SOURCE,
        artifacts,
        observations,
        warnings: report.warnings.clone(),
        notes,
    }
}

#[cfg(test)]
mod tests {
    use ghost_metadata::{Field, Finding, Format, Gps, Hashes, Segment};

    use super::*;

    fn report() -> Report {
        Report {
            format: Format::Docx,
            size: 1234,
            hashes: Hashes {
                md5: "m".into(),
                sha1: "s".into(),
                sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into(),
            },
            fields: vec![
                Field {
                    key: "core.creator".into(),
                    value: "Ana".into(),
                    role: Some(Role::Author),
                    segment: 0,
                    normalized: None,
                },
                Field {
                    key: "app.Company".into(),
                    value: "ACME  S.A.".into(),
                    role: Some(Role::Organization),
                    segment: 0,
                    normalized: None,
                },
                Field {
                    key: "core.revision".into(),
                    value: "7".into(),
                    role: None,
                    segment: 0,
                    normalized: None,
                },
            ],
            segments: vec![Segment {
                name: "docProps/core.xml".into(),
                media_type: "application/xml".into(),
                bytes: b"<x/>".to_vec(),
                truncated: false,
            }],
            gps: Some(Gps {
                latitude: 1.0,
                longitude: 2.0,
                altitude: None,
            }),
            findings: vec![
                Finding {
                    kind: FindingKind::Email,
                    value: "ana@example.com".into(),
                    detail: None,
                    key: "core.creator".into(),
                },
                Finding {
                    kind: FindingKind::NetworkPath,
                    value: r"\\srv01\x".into(),
                    detail: Some("srv01".into()),
                    key: "rels.oleObject".into(),
                },
                Finding {
                    kind: FindingKind::Url,
                    value: "https://intranet.example.com/a".into(),
                    detail: Some("intranet.example.com".into()),
                    key: "rels.hyperlink".into(),
                },
            ],
            properties: vec![],
            warnings: vec![],
        }
    }

    #[test]
    fn file_names_never_keep_paths() {
        assert_eq!(safe_file_name(r"C:\Users\yo\Desktop\a.pdf"), "a.pdf");
        assert_eq!(safe_file_name("/home/yo/b.docx"), "b.docx");
        assert_eq!(safe_file_name("  "), "(sin nombre)");
    }

    #[test]
    fn maps_roles_entities_and_findings() {
        let out = outcome(
            &report(),
            r"C:\tmp\informe.docx",
            "2026-12-01T10:00:00.000Z",
        );
        let by = |code: &str| {
            out.observations
                .iter()
                .filter(|o| o.predicate.as_str() == code)
                .collect::<Vec<_>>()
        };
        assert_eq!(out.artifacts.len(), 2);
        assert!(!String::from_utf8_lossy(&out.artifacts[0].body).contains("tmp"));
        assert_eq!(
            by("file.name")[0].object,
            ObservationObject::Literal("informe.docx".into())
        );
        assert_eq!(by("metadata.author").len(), 1);
        assert_eq!(by("metadata.field").len(), 1);
        assert!(matches!(&by("metadata.organization")[0].object,
            ObservationObject::Entity(e) if e.display() == "ACME S.A."));
        assert_eq!(by("metadata.mentions_email").len(), 1);
        assert_eq!(by("metadata.mentions_domain").len(), 1);
        assert_eq!(
            out.observations
                .iter()
                .filter(|o| o.predicate.as_str().starts_with("metadata.finding."))
                .count(),
            3
        );
        assert_eq!(by("metadata.finding.network_path").len(), 1);
        assert_eq!(by("metadata.gps").len(), 1);
        assert_eq!(out.notes.len(), 1);
        assert!(
            out.observations
                .iter()
                .all(|o| o.subject.key().starts_with("document:"))
        );
    }
}
