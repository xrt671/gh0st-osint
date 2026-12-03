//! Configuración de correo de un dominio por DNS sobre HTTPS.
//!
//! MX, SPF, DMARC, MTA-STS, TLS-RPT y BIMI en un paso; DKIM, por selectores conocidos, en otro
//! (son muchas consultas y el servidor autoritativo del objetivo las ve todas).
//!
//! La ausencia también es un dato: si no hay SPF o DMARC se registra `present: false`, para
//! distinguir «no tiene» de «no se ha comprobado».

use futures_util::future::join_all;
use ghost_core::EntityRef;
use ghost_core::entity::registrable_domain;
use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, SourceOutcome,
};
use ghost_net::dns::{DnsAnswer, RecordKind};
use ghost_net::{CancellationToken, Net, NetError};
use serde_json::{Value, json};

use crate::{SourceError, dns};

pub const SPF: Predicate = Predicate::new("mail.spf", None);
/// Dominio incluido por el SPF (`include:` o `redirect=`): suele delatar al proveedor de correo.
pub const SPF_INCLUDE: Predicate = Predicate::new("mail.spf_include", Some("spf_includes"));
pub const DMARC: Predicate = Predicate::new("mail.dmarc", None);
pub const MTA_STS: Predicate = Predicate::new("mail.mta_sts", None);
pub const TLS_RPT: Predicate = Predicate::new("mail.tls_rpt", None);
pub const BIMI: Predicate = Predicate::new("mail.bimi", None);
/// Selector DKIM encontrado (o `none` si no se encontró ninguno de los probados).
pub const DKIM: Predicate = Predicate::new("mail.dkim", None);
/// El selector DKIM es un CNAME hacia otro dominio: la firma la gestiona un proveedor.
pub const DKIM_DELEGATED: Predicate =
    Predicate::new("mail.dkim_delegated", Some("dkim_delegated_to"));

/// Valor de los hechos de ausencia.
pub const ABSENT: &str = "none";
const METHOD: &str = "doh-mail-records";
/// Límite de búsquedas DNS de SPF (RFC 7208 §4.6.4).
pub const SPF_LOOKUP_LIMIT: usize = 10;

// ── Análisis de registros (puro) ───────────────────────────────────────────────────────

/// Pares `etiqueta=valor` separados por `;` (DMARC, MTA-STS, TLS-RPT, BIMI, DKIM).
pub fn tags(record: &str) -> Vec<(String, String)> {
    record
        .split(';')
        .filter_map(|part| {
            let (k, v) = part.split_once('=')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// SPF analizado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spf {
    /// Calificador de `all` (`-all`, `~all`, `?all`, `+all`) o `None` si no hay.
    pub all: Option<String>,
    pub includes: Vec<String>,
    pub redirect: Option<String>,
    pub mechanisms: Vec<String>,
    /// Mecanismos que cuestan una búsqueda DNS en este registro (sin contar los anidados).
    pub lookups: usize,
}

pub fn parse_spf(record: &str) -> Spf {
    let mut spf = Spf {
        all: None,
        includes: Vec::new(),
        redirect: None,
        mechanisms: Vec::new(),
        lookups: 0,
    };
    for term in record.split_whitespace().skip(1) {
        let lower = term.to_ascii_lowercase();
        let bare = lower.trim_start_matches(['+', '-', '~', '?']);
        let qualifier = if lower.len() > bare.len() {
            &lower[..1]
        } else {
            "+"
        };
        if bare == "all" {
            spf.all = Some(format!("{qualifier}all"));
        } else if let Some(domain) = bare.strip_prefix("include:") {
            spf.includes.push(domain.to_owned());
            spf.lookups += 1;
        } else if let Some(domain) = bare.strip_prefix("redirect=") {
            spf.redirect = Some(domain.to_owned());
            spf.lookups += 1;
        } else if ["a", "mx", "ptr", "exists"].iter().any(|m| {
            bare == *m || bare.starts_with(&format!("{m}:")) || bare.starts_with(&format!("{m}/"))
        }) {
            spf.lookups += 1;
        }
        if !bare.starts_with("redirect=") && !bare.starts_with("exp=") {
            spf.mechanisms.push(term.to_owned());
        }
    }
    spf
}

/// Longitud aproximada de una clave RSA a partir de `p=` (base64 del SubjectPublicKeyInfo).
pub fn rsa_bits(p: &str) -> Option<u32> {
    use base64::Engine as _;
    let clean: String = p.chars().filter(|c| !c.is_whitespace()).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(clean)
        .ok()?;
    // Cabecera SPKI + módulo + exponente: ~38 bytes para 1024, 2048 y 4096 bits.
    let bits = (der.len().saturating_sub(38) * 8) as u32;
    [512_u32, 1024, 2048, 3072, 4096]
        .into_iter()
        .min_by_key(|b| b.abs_diff(bits))
}

// ── Recogida ───────────────────────────────────────────────────────────────────────────

struct Builder<'a> {
    domain: &'a EntityRef,
    outcome: SourceOutcome,
    first_error: Option<NetError>,
}

impl<'a> Builder<'a> {
    fn new(domain: &'a EntityRef) -> Self {
        Self {
            domain,
            outcome: SourceOutcome {
                source: dns::SOURCE,
                artifacts: Vec::new(),
                observations: Vec::new(),
                warnings: Vec::new(),
                notes: Vec::new(),
            },
            first_error: None,
        }
    }

    /// Guarda la respuesta como artefacto y devuelve su índice, o `None` si falló.
    fn answer(
        &mut self,
        label: &str,
        result: Result<DnsAnswer, NetError>,
    ) -> Result<Option<(usize, DnsAnswer)>, SourceError> {
        match result {
            Ok(answer) => {
                let index = self.outcome.artifacts.len();
                self.outcome.artifacts.push(ArtifactDraft {
                    fetched_at: answer.fetched_at.clone(),
                    request_summary: format!(
                        "POST {} {} {}",
                        answer.resolver,
                        answer.query_name,
                        answer.kind.as_str()
                    ),
                    media_type: "application/dns-message".into(),
                    body: answer.wire.clone(),
                });
                Ok(Some((index, answer)))
            }
            Err(NetError::Cancelled) => Err(NetError::Cancelled.into()),
            Err(error) => {
                self.outcome.warnings.push(format!("{label}: {error}"));
                self.first_error.get_or_insert(error);
                Ok(None)
            }
        }
    }

    fn push(
        &mut self,
        subject: &EntityRef,
        predicate: Predicate,
        object: ObservationObject,
        observed_at: &str,
        qualifiers: Value,
        artifact: usize,
    ) {
        self.outcome.observations.push(ObservationDraft {
            subject: subject.clone(),
            predicate,
            object,
            observed_at: observed_at.to_owned(),
            method: METHOD,
            credibility: Credibility::PROBABLE,
            transformations: vec!["dns-wire-decode"],
            qualifiers,
            artifact: Some(artifact),
        });
    }

    /// TXT con el prefijo de versión indicado (`v=DMARC1`…), registrado como literal o como
    /// ausencia.
    fn versioned_txt(
        &mut self,
        label: &str,
        predicate: Predicate,
        prefix: &str,
        result: Result<DnsAnswer, NetError>,
        describe: impl Fn(&str) -> Value,
    ) -> Result<bool, SourceError> {
        let Some((artifact, answer)) = self.answer(label, result)? else {
            return Ok(false);
        };
        let records: Vec<&str> = answer
            .records
            .iter()
            .filter(|r| r.kind == RecordKind::Txt)
            .map(|r| r.value.as_str())
            .filter(|v| {
                v.trim_start()
                    .to_ascii_lowercase()
                    .starts_with(&prefix.to_ascii_lowercase())
            })
            .collect();
        let domain = self.domain.clone();
        if records.is_empty() {
            self.push(
                &domain,
                predicate,
                ObservationObject::Literal(ABSENT.into()),
                &answer.fetched_at,
                json!({ "present": false, "query": answer.query_name }),
                artifact,
            );
            return Ok(false);
        }
        for record in &records {
            let mut qualifiers = describe(record);
            qualifiers["present"] = json!(true);
            qualifiers["query"] = json!(answer.query_name);
            if records.len() > 1 {
                qualifiers["multiple"] = json!(true);
            }
            self.push(
                &domain,
                predicate,
                ObservationObject::Literal((*record).to_owned()),
                &answer.fetched_at,
                qualifiers,
                artifact,
            );
        }
        if records.len() > 1 {
            self.outcome.notes.push(ghost_core::tr!("{label}: hay {} registros; la norma exige uno solo, así que los receptores pueden ignorarlos todos.", "{label}: there are {} records; the standard requires exactly one, so receivers may ignore them all.",
                records.len()
            ));
        }
        Ok(true)
    }

    fn finish(mut self) -> Result<SourceOutcome, SourceError> {
        if self.outcome.artifacts.is_empty() {
            let error = self
                .first_error
                .map_or_else(|| "sin respuesta".to_owned(), |e| e.to_string());
            return Err(SourceError::AllFailed(error));
        }
        self.outcome.notes.dedup();
        Ok(self.outcome)
    }
}

fn dmarc_qualifiers(record: &str) -> Value {
    let t = tags(record);
    let list = |name: &str| -> Vec<String> {
        tag(&t, name)
            .map(|v| {
                v.split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect()
            })
            .unwrap_or_default()
    };
    json!({
        "p": tag(&t, "p"), "sp": tag(&t, "sp"), "pct": tag(&t, "pct"),
        "adkim": tag(&t, "adkim"), "aspf": tag(&t, "aspf"),
        "rua": list("rua"), "ruf": list("ruf"),
    })
}

/// MX, SPF, DMARC, MTA-STS, TLS-RPT y BIMI.
pub async fn collect(
    net: &Net,
    domain: &EntityRef,
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let name = domain.canonical();
    let dmarc_name = format!("_dmarc.{name}");
    let sts_name = format!("_mta-sts.{name}");
    let rpt_name = format!("_smtp._tls.{name}");
    let bimi_name = format!("default._bimi.{name}");
    let (mx, txt, dmarc, sts, rpt, bimi) = tokio::join!(
        net.dns_query(name, RecordKind::Mx, cancel),
        net.dns_query(name, RecordKind::Txt, cancel),
        net.dns_query(&dmarc_name, RecordKind::Txt, cancel),
        net.dns_query(&sts_name, RecordKind::Txt, cancel),
        net.dns_query(&rpt_name, RecordKind::Txt, cancel),
        net.dns_query(&bimi_name, RecordKind::Txt, cancel),
    );

    let mut b = Builder::new(domain);
    // MX con el mismo predicado que Domain Intelligence: convergen en la misma relación.
    if let Some((artifact, answer)) = b.answer("MX", mx)? {
        let mx_records: Vec<_> = answer
            .records
            .iter()
            .filter(|r| r.kind == RecordKind::Mx)
            .collect();
        for record in mx_records {
            let object = if record.value.is_empty() {
                ObservationObject::Literal(".".into())
            } else {
                match EntityRef::domain(&record.value) {
                    Ok(host) => ObservationObject::Entity(host),
                    Err(_) => continue,
                }
            };
            b.push(
                &domain.clone(),
                Predicate::DNS_MX,
                object,
                &answer.fetched_at,
                json!({ "ttl": record.ttl, "preference": record.preference }),
                artifact,
            );
        }
    }

    // SPF y los dominios que incluye.
    let mut spf_records = Vec::new();
    if let Some((artifact, answer)) = b.answer("TXT", txt)? {
        let records: Vec<String> = answer
            .records
            .iter()
            .filter(|r| r.kind == RecordKind::Txt)
            .map(|r| r.value.clone())
            .filter(|v| v.to_ascii_lowercase().starts_with("v=spf1"))
            .collect();
        if records.is_empty() {
            b.push(
                &domain.clone(),
                SPF,
                ObservationObject::Literal(ABSENT.into()),
                &answer.fetched_at,
                json!({ "present": false }),
                artifact,
            );
        }
        for record in &records {
            let spf = parse_spf(record);
            b.push(
                &domain.clone(),
                SPF,
                ObservationObject::Literal(record.clone()),
                &answer.fetched_at,
                json!({
                    "present": true, "all": spf.all, "includes": spf.includes,
                    "redirect": spf.redirect, "lookups": spf.lookups,
                    "multiple": records.len() > 1,
                }),
                artifact,
            );
            for target in spf.includes.iter().chain(spf.redirect.iter()) {
                // Las macros (%{d}…) no son dominios concretos.
                if let Ok(included) = EntityRef::domain(target) {
                    b.push(
                        &domain.clone(),
                        SPF_INCLUDE,
                        ObservationObject::Entity(included),
                        &answer.fetched_at,
                        json!({ "via": if spf.redirect.as_deref() == Some(target) { "redirect" } else { "include" } }),
                        artifact,
                    );
                }
            }
            if spf.lookups > SPF_LOOKUP_LIMIT {
                b.outcome.notes.push(ghost_core::tr!(
                    "SPF: {} búsquedas DNS directas, por encima del límite de {SPF_LOOKUP_LIMIT}.",
                    "SPF: {} direct DNS lookups, over the limit of {SPF_LOOKUP_LIMIT}.",
                    spf.lookups
                ));
            }
            spf_records.push(spf);
        }
        if records.len() > 1 {
            b.outcome.notes.push(ghost_core::tr!(
                "SPF: hay {} registros; la norma exige uno solo (resultado permerror).",
                "SPF: there are {} records; the standard requires exactly one (permerror result).",
                records.len()
            ));
        }
    }

    // DMARC: si un subdominio no tiene, se aplica la política del dominio registrable.
    let found = b.versioned_txt("DMARC", DMARC, "v=DMARC1", dmarc, dmarc_qualifiers)?;
    if !found && let Some(org) = registrable_domain(name).filter(|r| r != name) {
        let org_query = format!("_dmarc.{org}");
        let result = net.dns_query(&org_query, RecordKind::Txt, cancel).await;
        if let Some((artifact, answer)) = b.answer("DMARC (dominio registrable)", result)? {
            for record in answer.records.iter().filter(|r| {
                r.kind == RecordKind::Txt && r.value.to_ascii_lowercase().starts_with("v=dmarc1")
            }) {
                let mut qualifiers = dmarc_qualifiers(&record.value);
                qualifiers["present"] = json!(true);
                qualifiers["inheritedFrom"] = json!(org);
                qualifiers["query"] = json!(answer.query_name);
                b.push(
                    &domain.clone(),
                    DMARC,
                    ObservationObject::Literal(record.value.clone()),
                    &answer.fetched_at,
                    qualifiers,
                    artifact,
                );
            }
        }
    }
    b.versioned_txt(
        "MTA-STS",
        MTA_STS,
        "v=STSv1",
        sts,
        |r| json!({ "id": tag(&tags(r), "id") }),
    )?;
    b.versioned_txt(
        "TLS-RPT",
        TLS_RPT,
        "v=TLSRPTv1",
        rpt,
        |r| json!({ "rua": tag(&tags(r), "rua") }),
    )?;
    b.versioned_txt("BIMI", BIMI, "v=BIMI1", bimi, |r| {
        let t = tags(r);
        json!({ "logo": tag(&t, "l"), "authority": tag(&t, "a") })
    })?;
    b.finish()
}

/// Prueba los selectores DKIM indicados.
pub async fn collect_dkim(
    net: &Net,
    domain: &EntityRef,
    selectors: &[&str],
    cancel: &CancellationToken,
) -> Result<SourceOutcome, SourceError> {
    let name = domain.canonical();
    let queries: Vec<String> = selectors
        .iter()
        .map(|s| format!("{s}._domainkey.{name}"))
        .collect();
    let answers = join_all(
        queries
            .iter()
            .map(|q| net.dns_query(q, RecordKind::Txt, cancel)),
    )
    .await;

    let mut b = Builder::new(domain);
    let mut found = 0;
    let mut last = None;
    for (selector, result) in selectors.iter().zip(answers) {
        let Some((artifact, answer)) = b.answer(&format!("DKIM {selector}"), result)? else {
            continue;
        };
        last = Some((artifact, answer.fetched_at.clone()));
        for record in answer.records.iter().filter(|r| r.kind == RecordKind::Txt) {
            let t = tags(&record.value);
            let Some(p) = tag(&t, "p") else { continue };
            let key_type = tag(&t, "k").unwrap_or("rsa").to_ascii_lowercase();
            let bits = if key_type == "rsa" { rsa_bits(p) } else { None };
            let mut qualifiers = json!({
                "present": true, "keyType": key_type, "bits": bits,
                "revoked": p.is_empty(), "record": crate::excerpt(&record.value, 300),
            });
            if record.owner != answer.query_name {
                // El selector es un CNAME hacia el proveedor (SendGrid, Mailchimp…).
                qualifiers["target"] = json!(record.owner);
                if let Ok(target) = EntityRef::domain(&record.owner) {
                    b.push(
                        &domain.clone(),
                        DKIM_DELEGATED,
                        ObservationObject::Entity(target),
                        &answer.fetched_at,
                        json!({ "selector": selector }),
                        artifact,
                    );
                }
            }
            found += 1;
            b.push(
                &domain.clone(),
                DKIM,
                ObservationObject::Literal((*selector).to_owned()),
                &answer.fetched_at,
                qualifiers,
                artifact,
            );
        }
    }
    if found == 0
        && let Some((artifact, fetched_at)) = last
    {
        b.push(
            &domain.clone(),
            DKIM,
            ObservationObject::Literal(ABSENT.into()),
            &fetched_at,
            json!({ "present": false, "selectorsTried": selectors.len() }),
            artifact,
        );
        b.outcome.notes.push(ghost_core::tr!("Ninguno de los {} selectores habituales tiene clave DKIM; el dominio puede usar otros.", "None of the {} common selectors has a DKIM key; the domain may use others.",
            selectors.len()
        ));
    }
    b.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_is_parsed() {
        let spf = parse_spf(
            "v=spf1 ip4:192.0.2.0/24 include:_spf.google.com include:mailgun.org mx -all",
        );
        assert_eq!(spf.all.as_deref(), Some("-all"));
        assert_eq!(spf.includes, ["_spf.google.com", "mailgun.org"]);
        assert_eq!(spf.lookups, 3);
        let soft = parse_spf("v=spf1 redirect=_spf.example.net");
        assert_eq!(soft.all, None);
        assert_eq!(soft.redirect.as_deref(), Some("_spf.example.net"));
        assert_eq!(parse_spf("v=spf1 +all").all.as_deref(), Some("+all"));
        assert_eq!(
            parse_spf("v=spf1 a:mail.example.com ~ALL").all.as_deref(),
            Some("~all")
        );
    }

    #[test]
    fn dmarc_tags_are_extracted() {
        let q = dmarc_qualifiers(
            "v=DMARC1; p=reject; sp=quarantine; rua=mailto:a@example.com,mailto:b@example.net; pct=100",
        );
        assert_eq!(q["p"], "reject");
        assert_eq!(q["sp"], "quarantine");
        assert_eq!(q["rua"].as_array().unwrap().len(), 2);
        assert_eq!(q["ruf"].as_array().unwrap().len(), 0);
    }

    #[test]
    fn rsa_key_length_is_estimated() {
        // Clave pública RSA de 2048 bits (SPKI, 294 bytes) en base64.
        let p = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA".to_owned() + &"A".repeat(392 - 44);
        assert_eq!(rsa_bits(&p), Some(2048));
        assert_eq!(rsa_bits("no-base64!"), None);
    }
}
