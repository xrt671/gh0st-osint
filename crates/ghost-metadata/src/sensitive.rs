//! Detección de información sensible en los metadatos: personas, direcciones de correo, nombres
//! de usuario en rutas locales, rutas de red internas, URLs, ubicación GPS y números de serie.
//!
//! Solo se buscan patrones en los valores ya extraídos (no en el contenido del documento).

use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::{Field, Gps, Role};

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum FindingKind {
    /// Nombre de una persona (autor, editor, comentarista).
    Person,
    Email,
    /// Nombre de usuario del sistema, sacado de una ruta (`C:\Users\<usuario>\…`).
    Username,
    /// Ruta local del equipo donde se creó o editó.
    LocalPath,
    /// Ruta de red interna (`\\servidor\recurso`). `detail` es el servidor.
    NetworkPath,
    Url,
    Location,
    Serial,
}

impl FindingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Person => "person",
            Self::Email => "email",
            Self::Username => "username",
            Self::LocalPath => "local_path",
            Self::NetworkPath => "network_path",
            Self::Url => "url",
            Self::Location => "location",
            Self::Serial => "serial",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct Finding {
    pub kind: FindingKind,
    pub value: String,
    /// Dato derivado: servidor de una ruta de red, dominio de una URL.
    pub detail: Option<String>,
    /// Campo en el que aparece.
    pub key: String,
}

#[allow(clippy::unwrap_used)] // Expresiones constantes, cubiertas por las pruebas.
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?)*\.[a-z]{2,24}\b").unwrap()
});
#[allow(clippy::unwrap_used)]
static URL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:https?|ftp)://([^\s"'<>/\\?#]+)[^\s"'<>]*"#).unwrap());
#[allow(clippy::unwrap_used)]
static WINDOWS_PROFILE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b[a-z]:[\\/]+(?:users|documents and settings)[\\/]+([^\\/:*?"<>|\r\n]{1,64})"#,
    )
    .unwrap()
});
#[allow(clippy::unwrap_used)]
static UNIX_HOME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\s"'=(:])/(?:home|Users)/([A-Za-z0-9._-]{1,64})"#).unwrap()
});
#[allow(clippy::unwrap_used)]
static WINDOWS_DRIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[\s/])[a-z]:\\").unwrap());
#[allow(clippy::unwrap_used)]
static UNC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^\\/:])(?:\\\\|file://)([a-z0-9][a-z0-9._$-]{0,252})[\\/]").unwrap()
});

/// Dominios de esquemas y espacios de nombres que aparecen en casi todos los metadatos y no
/// dicen nada del documento.
const SCHEMA_HOSTS: &[&str] = &[
    "ns.adobe.com",
    "www.w3.org",
    "purl.org",
    "schemas.openxmlformats.org",
    "schemas.microsoft.com",
    "iptc.org",
    "ns.useplus.org",
    "cipa.jp",
    "www.aiim.org",
    "www.npes.org",
    "ns.microsoft.com",
    "www.iec.ch",
    "www.color.org",
];

/// Valores de relleno que no identifican a nadie.
const PLACEHOLDER_PEOPLE: &[&str] = &[
    "unknown", "author", "autor", "user", "usuario", "-", "n/a", "none", "owner", "default",
];
const GENERIC_USERS: &[&str] = &[
    "public",
    "default",
    "all users",
    "default user",
    "<username>",
];

fn push(
    findings: &mut Vec<Finding>,
    kind: FindingKind,
    value: &str,
    detail: Option<String>,
    key: &str,
) {
    let value = value
        .trim()
        .trim_end_matches(['.', ',', ';', ')'])
        .to_owned();
    if value.is_empty() || findings.iter().any(|f| f.kind == kind && f.value == value) {
        return;
    }
    findings.push(Finding {
        kind,
        value,
        detail,
        key: key.to_owned(),
    });
}

pub(crate) fn detect(fields: &[Field], gps: Option<Gps>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for field in fields {
        let value = field.value.as_str();
        let key = field.key.as_str();
        match field.role {
            Some(Role::Author | Role::LastEditor | Role::Person)
                if !PLACEHOLDER_PEOPLE.contains(&value.to_lowercase().as_str())
                    && !EMAIL.is_match(value)
                    && value.chars().any(char::is_alphabetic) =>
            {
                push(&mut findings, FindingKind::Person, value, None, key);
            }
            Some(Role::Serial) => push(&mut findings, FindingKind::Serial, value, None, key),
            _ => {}
        }
        for m in EMAIL.find_iter(value) {
            push(&mut findings, FindingKind::Email, m.as_str(), None, key);
        }
        for c in URL.captures_iter(value) {
            let host = c
                .get(1)
                .map(|h| h.as_str().to_lowercase())
                .unwrap_or_default();
            let host = host.rsplit('@').next().unwrap_or_default();
            let host = host.split(':').next().unwrap_or_default().to_owned();
            if SCHEMA_HOSTS.contains(&host.as_str()) {
                continue;
            }
            if let Some(m) = c.get(0) {
                push(&mut findings, FindingKind::Url, m.as_str(), Some(host), key);
            }
        }
        let mut local = false;
        for c in WINDOWS_PROFILE
            .captures_iter(value)
            .chain(UNIX_HOME.captures_iter(value))
        {
            if let Some(user) = c.get(1).map(|u| u.as_str().trim())
                && !GENERIC_USERS.contains(&user.to_lowercase().as_str())
            {
                push(&mut findings, FindingKind::Username, user, None, key);
            }
            local = true;
        }
        for c in UNC.captures_iter(value) {
            let host = c.get(1).map(|h| h.as_str().to_lowercase());
            // `file:///C:/…` es local: el «servidor» está vacío y la regex no lo captura.
            push(&mut findings, FindingKind::NetworkPath, value, host, key);
        }
        if local || (WINDOWS_DRIVE.is_match(value) && !UNC.is_match(value)) {
            push(&mut findings, FindingKind::LocalPath, value, None, key);
        }
    }
    if let Some(gps) = gps {
        push(
            &mut findings,
            FindingKind::Location,
            &format!("{:.6}, {:.6}", gps.latitude, gps.longitude),
            None,
            "gps",
        );
    }
    findings.sort_by_key(|f| f.kind);
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn field(key: &str, value: &str, role: Option<Role>) -> Field {
        Field {
            key: key.into(),
            value: value.into(),
            role,
            segment: 0,
            normalized: None,
        }
    }

    fn kinds(findings: &[Finding], kind: FindingKind) -> Vec<(String, Option<String>)> {
        findings
            .iter()
            .filter(|f| f.kind == kind)
            .map(|f| (f.value.clone(), f.detail.clone()))
            .collect()
    }

    #[test]
    fn finds_people_users_paths_and_contacts() {
        let fields = [
            field("core.creator", "Ana García", Some(Role::Author)),
            field("core.lastModifiedBy", "Unknown", Some(Role::LastEditor)),
            field(
                "rels.attachedTemplate",
                r"file:///C:\Users\jdoe\AppData\Normal.dotm",
                Some(Role::Template),
            ),
            field(
                "rels.oleObject",
                r"\\fileserver01.corp.example\finanzas\q3.xlsx",
                None,
            ),
            field(
                "rels.hyperlink",
                "https://intranet.example.com/wiki?x=1",
                None,
            ),
            field("xmp.x", "http://ns.adobe.com/xap/1.0/", None),
            field("custom.Contacto", "escribe a ana.garcia@example.com.", None),
            field(
                "odf.meta:template",
                "/home/ana/plantillas/base.ott",
                Some(Role::Template),
            ),
            field("exif.BodySerialNumber", "123456", Some(Role::Serial)),
        ];
        let gps = Some(Gps {
            latitude: 40.4168,
            longitude: -3.7038,
            altitude: None,
        });
        let found = detect(&fields, gps);
        assert_eq!(
            kinds(&found, FindingKind::Person),
            [("Ana García".into(), None)]
        );
        assert_eq!(
            kinds(&found, FindingKind::Username),
            [("jdoe".into(), None), ("ana".into(), None)]
        );
        assert_eq!(kinds(&found, FindingKind::LocalPath).len(), 2);
        assert_eq!(
            kinds(&found, FindingKind::NetworkPath),
            [(
                r"\\fileserver01.corp.example\finanzas\q3.xlsx".into(),
                Some("fileserver01.corp.example".into())
            )]
        );
        assert_eq!(
            kinds(&found, FindingKind::Url),
            [(
                "https://intranet.example.com/wiki?x=1".into(),
                Some("intranet.example.com".into())
            )]
        );
        assert_eq!(
            kinds(&found, FindingKind::Email),
            [("ana.garcia@example.com".into(), None)]
        );
        assert_eq!(
            kinds(&found, FindingKind::Serial),
            [("123456".into(), None)]
        );
        assert_eq!(
            kinds(&found, FindingKind::Location),
            [("40.416800, -3.703800".into(), None)]
        );
    }
}
