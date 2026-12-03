//! Exposición en filtraciones: Have I Been Pwned (API oficial v3) y Pwned Passwords.
//!
//! Solo exposición: en qué filtraciones aparece una dirección, con el nombre de la filtración,
//! su fecha y las clases de datos expuestas. **Nunca** se descargan, consultan ni indexan
//! volcados, combolists o pastes, ni se obtienen contraseñas.
//!
//! - `breachedaccount` requiere la clave de API del usuario (cabecera `hibp-api-key`). La clave
//!   no aparece en el artefacto ni en los mensajes.
//! - Pwned Passwords usa k-anonymity: solo salen del equipo los 5 primeros caracteres del SHA-1
//!   de la contraseña; la comparación es local, con relleno (`Add-Padding`) para que el tamaño
//!   de la respuesta no revele nada. El resultado no se guarda en la investigación.

use std::time::Duration;

use ghost_core::EntityRef;
use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_net::{CancellationToken, Net, NetError, RequestSpec};
use serde::Deserialize;
use serde_json::json;
use sha1::{Digest, Sha1};

use crate::SourceError;

pub const SOURCE: SourceInfo = SourceInfo {
    id: "hibp",
    name: "Have I Been Pwned",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "hibp",
    url: "https://haveibeenpwned.com",
};

/// La dirección aparece en la filtración.
pub const EXPOSED_IN: Predicate = Predicate::new("breach.exposed_in", Some("exposed_in"));
/// Número de filtraciones en las que aparece (también `0`: comprobado y sin resultados).
pub const COUNT: Predicate = Predicate::new("breach.count", None);
/// Servicio filtrado.
pub const BREACH_OF: Predicate = Predicate::new("breach.domain", Some("breach_of"));
pub const DATE: Predicate = Predicate::new("breach.date", None);
pub const ADDED: Predicate = Predicate::new("breach.added", None);
pub const DATA_CLASS: Predicate = Predicate::new("breach.data_class", None);
pub const PWN_COUNT: Predicate = Predicate::new("breach.pwn_count", None);
pub const VERIFIED: Predicate = Predicate::new("breach.verified", None);

const METHOD: &str = "hibp-api-v3-breachedaccount";
/// El plan más básico de HIBP admite 10 peticiones por minuto.
const MIN_INTERVAL: Duration = Duration::from_secs(6);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Breach {
    name: String,
    title: Option<String>,
    domain: Option<String>,
    breach_date: Option<String>,
    added_date: Option<String>,
    pwn_count: Option<u64>,
    #[serde(default)]
    data_classes: Vec<String>,
    is_verified: Option<bool>,
    is_fabricated: Option<bool>,
    is_spam_list: Option<bool>,
}

/// Codifica una dirección para la ruta de la URL.
fn path_encode(value: &str) -> String {
    value
        .bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'@' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Convierte la respuesta en observaciones. `body = None` significa 404: sin filtraciones.
pub fn build_outcome(
    email: &EntityRef,
    body: Option<&[u8]>,
    artifact: ArtifactDraft,
) -> Result<SourceOutcome, SourceError> {
    let breaches: Vec<Breach> = match body {
        Some(body) => serde_json::from_slice(body)
            .map_err(|e| SourceError::Parse(format!("JSON de HIBP: {e}")))?,
        None => Vec::new(),
    };
    let observed_at = artifact.fetched_at.clone();
    let draft = |subject: EntityRef, predicate, object, qualifiers| ObservationDraft {
        subject,
        predicate,
        object,
        observed_at: observed_at.clone(),
        method: METHOD,
        credibility: Credibility::PROBABLE,
        transformations: vec![],
        qualifiers,
        artifact: Some(0),
    };
    let literal = |v: String| ObservationObject::Literal(v);

    let mut observations = vec![draft(
        email.clone(),
        COUNT,
        literal(breaches.len().to_string()),
        json!({}),
    )];
    let mut notes = Vec::new();
    for breach in &breaches {
        let Ok(entity) = EntityRef::breach(&breach.name, breach.title.as_deref()) else {
            continue;
        };
        observations.push(draft(
            email.clone(),
            EXPOSED_IN,
            ObservationObject::Entity(entity.clone()),
            json!({
                "breachDate": breach.breach_date,
                "dataClasses": breach.data_classes,
                "spamList": breach.is_spam_list,
                "fabricated": breach.is_fabricated,
            }),
        ));
        if let Some(domain) = breach
            .domain
            .as_deref()
            .filter(|d| !d.is_empty())
            .and_then(|d| EntityRef::domain(d).ok())
        {
            observations.push(draft(
                entity.clone(),
                BREACH_OF,
                ObservationObject::Entity(domain),
                json!({}),
            ));
        }
        for (predicate, value) in [
            (DATE, breach.breach_date.clone()),
            (ADDED, breach.added_date.clone()),
            (PWN_COUNT, breach.pwn_count.map(|c| c.to_string())),
            (VERIFIED, breach.is_verified.map(|v| v.to_string())),
        ] {
            if let Some(value) = value {
                observations.push(draft(entity.clone(), predicate, literal(value), json!({})));
            }
        }
        for class in &breach.data_classes {
            observations.push(draft(
                entity.clone(),
                DATA_CLASS,
                literal(class.clone()),
                json!({}),
            ));
        }
    }
    if breaches.iter().any(|b| b.is_fabricated == Some(true)) {
        notes.push(ghost_core::tr!(
            "Alguna filtración está marcada por HIBP como probablemente fabricada.",
            "HIBP marks some breach as probably fabricated."
        ));
    }
    Ok(SourceOutcome {
        source: SOURCE,
        artifacts: vec![artifact],
        observations,
        warnings: Vec::new(),
        notes,
    })
}

pub async fn collect_breaches(
    net: &Net,
    email: &EntityRef,
    api_key: &str,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let url = format!(
        "https://haveibeenpwned.com/api/v3/breachedaccount/{}?truncateResponse=false",
        path_encode(email.canonical())
    );
    let headers = [("hibp-api-key", api_key)];
    let spec = RequestSpec {
        min_interval: MIN_INTERVAL,
        timeout: Duration::from_secs(30),
        headers: &headers,
        ..RequestSpec::get("hibp", &url)
    };
    let (body, fetched_at) = match net.fetch(&spec, cancel).await {
        Ok(fetched) => (Some(fetched.body), fetched.fetched_at),
        // 404 = la dirección no aparece en ninguna filtración.
        Err(NetError::Http { status: 404 }) => (None, ghost_net::now()),
        Err(NetError::Http { status: 401 }) => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "HIBP rechazó la clave de API (401): revísala en Settings",
                "HIBP rejected the API key (401): check it in Settings"
            )));
        }
        Err(NetError::Http { status: 403 }) => {
            return Err(SourceError::Unsupported(ghost_core::tr!(
                "HIBP denegó la consulta (403): la clave no tiene acceso a esta API",
                "HIBP denied the query (403): the key has no access to this API"
            )));
        }
        Err(error) => return Err(error.into()),
    };
    let artifact = ArtifactDraft {
        fetched_at,
        // Sin la clave: solo la URL.
        request_summary: format!("GET {url}"),
        media_type: "application/json".into(),
        body: body
            .clone()
            .unwrap_or_else(|| b"[] (HTTP 404: sin filtraciones)".to_vec()),
    };
    build_outcome(email, body.as_deref(), artifact)
}

// ── Pwned Passwords ────────────────────────────────────────────────────────────────────

/// SHA-1 en hexadecimal mayúscula dividido en prefijo (5) y sufijo (35).
pub fn sha1_split(password: &str) -> (String, String) {
    let hash = hex::encode_upper(Sha1::digest(password.as_bytes()));
    let (prefix, suffix) = hash.split_at(5);
    (prefix.to_owned(), suffix.to_owned())
}

/// Busca el sufijo en una respuesta de `/range`. Las líneas de relleno tienen recuento 0.
pub fn parse_range(body: &str, suffix: &str) -> Result<u64, SourceError> {
    for line in body.lines() {
        let Some((candidate, count)) = line.trim().split_once(':') else {
            continue;
        };
        if candidate.eq_ignore_ascii_case(suffix) {
            return count
                .trim()
                .parse()
                .map_err(|_| SourceError::Parse("recuento no válido en Pwned Passwords".into()));
        }
    }
    Ok(0)
}

/// Veces que la contraseña aparece en filtraciones conocidas (0 = ninguna). La contraseña no
/// sale del equipo; solo el prefijo de su SHA-1.
pub async fn pwned_password_count(
    net: &Net,
    password: &str,
    cancel: &CancellationToken,
) -> Result<u64, SourceError> {
    let (prefix, suffix) = sha1_split(password);
    let url = format!("https://api.pwnedpasswords.com/range/{prefix}");
    let headers = [("Add-Padding", "true")];
    let spec = RequestSpec {
        accept: "text/plain",
        headers: &headers,
        max_bytes: 2 * 1024 * 1024,
        ..RequestSpec::get("pwnedpasswords", &url)
    };
    let fetched = net.fetch(&spec, cancel).await?;
    let body = String::from_utf8_lossy(&fetched.body);
    parse_range(&body, &suffix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const RESPONSE: &[u8] = br#"[{
      "Name": "Adobe", "Title": "Adobe", "Domain": "adobe.com",
      "BreachDate": "2013-10-04", "AddedDate": "2013-12-04T00:00:00Z", "PwnCount": 152445165,
      "DataClasses": ["Email addresses", "Password hints", "Passwords", "Usernames"],
      "IsVerified": true, "IsFabricated": false, "IsSpamList": false
    }]"#;

    fn artifact() -> ArtifactDraft {
        ArtifactDraft {
            fetched_at: "2026-12-01T10:00:00.000Z".into(),
            request_summary: "GET x".into(),
            media_type: "application/json".into(),
            body: vec![],
        }
    }

    #[test]
    fn breaches_become_entities_with_data_classes() {
        let email = EntityRef::email("ana@example.com").unwrap();
        let outcome = build_outcome(&email, Some(RESPONSE), artifact()).unwrap();
        let exposed = outcome
            .observations
            .iter()
            .find(|o| o.predicate == EXPOSED_IN)
            .unwrap();
        assert!(
            matches!(&exposed.object, ObservationObject::Entity(e) if e.key() == "breach:adobe")
        );
        let classes = outcome
            .observations
            .iter()
            .filter(|o| o.predicate == DATA_CLASS)
            .count();
        assert_eq!(classes, 4);
        assert!(
            outcome
                .observations
                .iter()
                .any(|o| o.predicate == BREACH_OF)
        );
        let count = outcome
            .observations
            .iter()
            .find(|o| o.predicate == COUNT)
            .unwrap();
        assert_eq!(count.object, ObservationObject::Literal("1".into()));
    }

    #[test]
    fn not_found_is_recorded_as_zero() {
        let email = EntityRef::email("ana@example.com").unwrap();
        let outcome = build_outcome(&email, None, artifact()).unwrap();
        assert_eq!(outcome.observations.len(), 1);
        assert_eq!(
            outcome.observations[0].object,
            ObservationObject::Literal("0".into())
        );
    }

    #[test]
    fn emails_are_encoded_for_the_path() {
        assert_eq!(
            path_encode("ana+news@example.com"),
            "ana%2Bnews@example.com"
        );
    }

    #[test]
    fn k_anonymity_sends_only_the_prefix() {
        // SHA-1("password") = 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8
        let (prefix, suffix) = sha1_split("password");
        assert_eq!(prefix, "5BAA6");
        assert_eq!(suffix, "1E4C9B93F3F0682250B6CF8331B7EE68FD8");
        let body = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n1E4C9B93F3F0682250B6CF8331B7EE68FD8:9545824\r\nFFFFF00000000000000000000000000000F:0";
        assert_eq!(parse_range(body, &suffix).unwrap(), 9_545_824);
        assert_eq!(
            parse_range(body, "00000000000000000000000000000000000").unwrap(),
            0
        );
    }
}
