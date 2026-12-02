//! Módulo Threat Intelligence: reputación e indicadores de compromiso de una IP, un dominio o un
//! hash de archivo en fuentes autorizadas.
//!
//! | Paso | Fuente | Indicadores | Clave |
//! |---|---|---|---|
//! | VirusTotal | API v3 | IP, dominio, hash | sí |
//! | abuse.ch | URLhaus, ThreatFox, MalwareBazaar | IP, dominio, hash | sí (Auth-Key) |
//! | AbuseIPDB | API v2 `check` | IP | sí |
//! | OTX | `indicators/*/general` | IP, dominio, hash | no |
//! | GreyNoise | Community API | IPv4 | no |
//! | InternetDB | Shodan | IP | no |
//! | Tor | lista de nodos de salida | IP | no |
//! | Personalizadas | APIs que el analista da de alta en Ajustes (`custom.rs`) | las que elija | opcional |
//!
//! Todas son consultas a terceros (`third_party_passive`): el objetivo no las ve. Solo se
//! consulta el indicador; nunca se suben archivos ni URLs ni se descargan muestras.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;

use ghost_core::entity::CanonicalError;
use ghost_core::ip::{IpScope, ip_scope};
use ghost_core::provenance::{SourceInfo, SourceOutcome};
use ghost_core::{EntityKind, EntityRef, InvestigationId};
use ghost_secrets::SecretKey;
use ghost_sources::threat::{HashAlgo, Indicator};
use ghost_sources::{
    SourceError, abusech, abuseipdb, greynoise, internetdb, otx, tor_exit, virustotal,
};
use serde::Deserialize;
use serde_json::json;

use crate::custom::custom_step;
use crate::jobs::{JobEvent, JobSummary, SkipReason, Step, StepReport};
use crate::runner::{Emit, Run, skip, step, with_source};
use crate::{Engine, EngineError, blocking};

pub const MODULE: &str = "threat";

/// Fuentes que se consultan.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ThreatRequest {
    pub virustotal: bool,
    pub abusech: bool,
    pub abuseipdb: bool,
    pub otx: bool,
    pub greynoise: bool,
    pub internetdb: bool,
    pub tor: bool,
    /// Identificadores de las fuentes personalizadas que se consultan.
    #[serde(default)]
    pub custom: Vec<u32>,
}

/// Entrada del módulo: IP pública, hash (MD5, SHA-1, SHA-256) o dominio (una URL se reduce a
/// su dominio).
pub fn parse_indicator(input: &str) -> Result<EntityRef, EngineError> {
    let value = input.trim();
    if value.is_empty() {
        return Err(EngineError::InvalidInput(CanonicalError::Empty));
    }
    let bare = value.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = bare.parse::<IpAddr>() {
        return match ip_scope(ip) {
            IpScope::Public => Ok(EntityRef::from_ip(ip)),
            _ => Err(EngineError::InvalidIp(CanonicalError::NonPublicIp)),
        };
    }
    let lower = value.to_ascii_lowercase();
    let prefixed = ["md5:", "sha1:", "sha256:"]
        .iter()
        .any(|p| lower.starts_with(p));
    let looks_like_hash =
        matches!(lower.len(), 32 | 40 | 64) && lower.bytes().all(|b| b.is_ascii_hexdigit());
    if prefixed || looks_like_hash {
        return Ok(EntityRef::file_hash(value)?);
    }
    Ok(EntityRef::domain(value)?)
}

/// Qué fuentes admiten el indicador.
fn applicable(step: Step, indicator: &Indicator) -> bool {
    match step {
        Step::VirusTotal | Step::AbuseCh | Step::Otx => true,
        Step::GreyNoise => matches!(indicator, Indicator::Ip(ip) if ip.is_ipv4()),
        Step::AbuseIpdb | Step::InternetDb | Step::TorExit => {
            matches!(indicator, Indicator::Ip(_))
        }
        _ => false,
    }
}

/// Estado de la clave de una fuente.
enum Key {
    NotNeeded,
    Missing(&'static str),
    Present(String),
}

/// Paso de una fuente de threat intelligence: comprueba que admite el indicador y que tiene
/// clave antes de aplicar el perfil OPSEC y consultar.
async fn source_step<F, Fut>(
    ctx: Arc<Run>,
    step_id: Step,
    source: SourceInfo,
    requested: bool,
    is_applicable: bool,
    key: Key,
    collect: F,
) -> StepReport
where
    F: FnOnce(Arc<Run>, String) -> Fut,
    Fut: Future<Output = Result<SourceOutcome, SourceError>>,
{
    if requested && !is_applicable {
        return skip(&ctx, step_id, SkipReason::NotApplicable);
    }
    let key = match key {
        Key::Missing(service) if requested && ctx.profile.allows(source.class) => {
            return skip(
                &ctx,
                step_id,
                SkipReason::ApiKeyMissing {
                    service: service.into(),
                },
            );
        }
        Key::Present(key) => key,
        Key::NotNeeded | Key::Missing(_) => String::new(),
    };
    step(ctx, step_id, source.class, requested, |c| async move {
        let collected = collect(Arc::clone(&c), key);
        with_source(&c, step_id, source, collected).await
    })
    .await
}

impl Engine {
    async fn key_for(
        &self,
        requested: bool,
        key: SecretKey,
        service: &'static str,
    ) -> Result<Key, EngineError> {
        if !requested {
            return Ok(Key::NotNeeded);
        }
        Ok(match self.secret(key).await? {
            Some(value) => Key::Present(value),
            None => Key::Missing(service),
        })
    }

    /// Consulta la reputación de un indicador. Un MD5 o SHA-1 de un archivo ya analizado en la
    /// investigación se resuelve a ese archivo (su SHA-256).
    pub async fn run_threat(
        &self,
        investigation: InvestigationId,
        input: &str,
        request: ThreatRequest,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let mut target = parse_indicator(input)?;
        if target.kind() == EntityKind::Indicator
            && let Some(Indicator::Hash { algo, hex }) = Indicator::from_entity(&target)
        {
            let predicate = match algo {
                HashAlgo::Md5 => "file.md5",
                HashAlgo::Sha1 => "file.sha1",
                HashAlgo::Sha256 => "file.sha256",
            };
            let found = blocking(self.workspace(), move |ws| {
                ws.document_by_hash(investigation, predicate, &hex)
            })
            .await?;
            if let Some(sha256) = found {
                target = EntityRef::document(&sha256, None)?;
            }
        }
        let indicator = Indicator::from_entity(&target)
            .ok_or_else(|| EngineError::Internal("indicador sin forma consultable".into()))?;
        let wanted = |step: Step, requested: bool| requested && applicable(step, &indicator);
        // Fuentes personalizadas pedidas que admiten este tipo de indicador.
        let kind = ghost_sources::custom::indicator_kind(&indicator);
        let custom_sources: Vec<_> = self
            .select_custom_sources(&request.custom)
            .await?
            .into_iter()
            .filter(|s| s.source.supports(kind))
            .collect();
        let custom_requested = !request.custom.is_empty();
        if custom_sources.is_empty()
            && ![
                wanted(Step::VirusTotal, request.virustotal),
                wanted(Step::AbuseCh, request.abusech),
                wanted(Step::AbuseIpdb, request.abuseipdb),
                wanted(Step::Otx, request.otx),
                wanted(Step::GreyNoise, request.greynoise),
                wanted(Step::InternetDb, request.internetdb),
                wanted(Step::TorExit, request.tor),
            ]
            .contains(&true)
        {
            return Err(EngineError::NothingToDo);
        }

        // Las claves se leen antes de empezar; nunca salen del motor.
        let vt_key = self
            .key_for(
                wanted(Step::VirusTotal, request.virustotal),
                SecretKey::VirusTotalApiKey,
                "virustotal",
            )
            .await?;
        let abusech_key = self
            .key_for(
                wanted(Step::AbuseCh, request.abusech),
                SecretKey::AbuseChAuthKey,
                "abusech",
            )
            .await?;
        let abuseipdb_key = self
            .key_for(
                wanted(Step::AbuseIpdb, request.abuseipdb),
                SecretKey::AbuseIpdbApiKey,
                "abuseipdb",
            )
            .await?;

        let params = json!({
            "indicator": indicator.value(),
            "indicatorKind": indicator.kind(),
            "virustotal": request.virustotal,
            "abusech": request.abusech,
            "abuseipdb": request.abuseipdb,
            "otx": request.otx,
            "greynoise": request.greynoise,
            "internetdb": request.internetdb,
            "tor": request.tor,
            "custom": request.custom,
        });
        let emit: Emit = Arc::new(emit);
        let is = |step: Step| applicable(step, &indicator);
        let (vt_ok, ac_ok, aip_ok, otx_ok, gn_ok, idb_ok, tor_ok) = (
            is(Step::VirusTotal),
            is(Step::AbuseCh),
            is(Step::AbuseIpdb),
            is(Step::Otx),
            is(Step::GreyNoise),
            is(Step::InternetDb),
            is(Step::TorExit),
        );
        self.run_job(
            investigation,
            MODULE,
            target,
            params,
            emit,
            |ctx| async move {
                let (vt, ac, aip, ox, gn, idb, tor, cs) = tokio::join!(
                    source_step(
                        Arc::clone(&ctx),
                        Step::VirusTotal,
                        virustotal::SOURCE,
                        request.virustotal,
                        vt_ok,
                        vt_key,
                        |c, key| async move {
                            virustotal::collect(&c.net, &c.target, &key, &c.cancel).await
                        },
                    ),
                    source_step(
                        Arc::clone(&ctx),
                        Step::AbuseCh,
                        abusech::SOURCE,
                        request.abusech,
                        ac_ok,
                        abusech_key,
                        |c, key| async move {
                            abusech::collect(&c.net, &c.target, &key, &c.cancel).await
                        },
                    ),
                    source_step(
                        Arc::clone(&ctx),
                        Step::AbuseIpdb,
                        abuseipdb::SOURCE,
                        request.abuseipdb,
                        aip_ok,
                        abuseipdb_key,
                        |c, key| async move {
                            abuseipdb::collect(&c.net, &c.target, &key, &c.cancel).await
                        },
                    ),
                    source_step(
                        Arc::clone(&ctx),
                        Step::Otx,
                        otx::SOURCE,
                        request.otx,
                        otx_ok,
                        Key::NotNeeded,
                        |c, _| async move { otx::collect(&c.net, &c.target, &c.cancel).await },
                    ),
                    source_step(
                        Arc::clone(&ctx),
                        Step::GreyNoise,
                        greynoise::SOURCE,
                        request.greynoise,
                        gn_ok,
                        Key::NotNeeded,
                        |c, _| async move {
                            greynoise::collect(&c.net, &c.target, &c.cancel).await
                        },
                    ),
                    source_step(
                        Arc::clone(&ctx),
                        Step::InternetDb,
                        internetdb::SOURCE,
                        request.internetdb,
                        idb_ok,
                        Key::NotNeeded,
                        |c, _| async move {
                            internetdb::collect(&c.net, &c.target, &c.cancel).await
                        },
                    ),
                    source_step(
                        Arc::clone(&ctx),
                        Step::TorExit,
                        tor_exit::SOURCE,
                        request.tor,
                        tor_ok,
                        Key::NotNeeded,
                        |c, _| async move {
                            tor_exit::collect(&c.net, &c.target, &c.cancel).await
                        },
                    ),
                    custom_step(Arc::clone(&ctx), custom_requested, custom_sources),
                );
                vec![vt, ac, aip, ox, gn, idb, tor, cs]
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::{NewInvestigation, OpsecProfile};
    use ghost_secrets::MemoryStore;
    use ghost_store::Workspace;

    use super::*;
    use crate::jobs::StepOutcome;

    const NONE: ThreatRequest = ThreatRequest {
        virustotal: false,
        abusech: false,
        abuseipdb: false,
        otx: false,
        greynoise: false,
        internetdb: false,
        tor: false,
        custom: Vec::new(),
    };

    fn engine() -> (tempfile::TempDir, Engine, InvestigationId) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
        let id = ws
            .create(&NewInvestigation {
                name: "Threat".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Strict,
            })
            .unwrap()
            .id;
        let engine = Engine::new(ws, "GH0ST-test")
            .unwrap()
            .with_secret_store(Arc::new(MemoryStore::default()));
        (dir, engine, id)
    }

    #[test]
    fn parses_ips_hashes_and_domains() {
        assert_eq!(parse_indicator(" 8.8.8.8 ").unwrap().key(), "ip:8.8.8.8");
        assert_eq!(
            parse_indicator("[2001:4860:4860::8888]").unwrap().key(),
            "ip:2001:4860:4860::8888"
        );
        assert!(matches!(
            parse_indicator("10.0.0.1"),
            Err(EngineError::InvalidIp(CanonicalError::NonPublicIp))
        ));
        assert_eq!(
            parse_indicator("44D88612FEA8A8F36DE82E1278ABB02F")
                .unwrap()
                .key(),
            "indicator:md5:44d88612fea8a8f36de82e1278abb02f"
        );
        assert_eq!(
            parse_indicator("275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f")
                .unwrap()
                .kind(),
            EntityKind::Document
        );
        assert!(matches!(
            parse_indicator("md5:xyz"),
            Err(EngineError::InvalidInput(CanonicalError::InvalidHash))
        ));
        assert_eq!(
            parse_indicator("https://Evil.Example/x").unwrap().key(),
            "domain:evil.example"
        );
        assert!(parse_indicator("  ").is_err());
    }

    #[tokio::test]
    async fn rejects_requests_without_applicable_sources() {
        let (_dir, engine, id) = engine();
        assert!(matches!(
            engine.run_threat(id, "8.8.8.8", NONE, |_| {}).await,
            Err(EngineError::NothingToDo)
        ));
        // AbuseIPDB, GreyNoise, InternetDB y Tor solo admiten IP.
        let ip_only = ThreatRequest {
            abuseipdb: true,
            greynoise: true,
            internetdb: true,
            tor: true,
            ..NONE
        };
        assert!(matches!(
            engine.run_threat(id, "example.com", ip_only, |_| {}).await,
            Err(EngineError::NothingToDo)
        ));
    }

    #[tokio::test]
    async fn missing_keys_and_inapplicable_sources_are_skipped_without_network() {
        let (_dir, engine, id) = engine();
        let request = ThreatRequest {
            virustotal: true,
            abuseipdb: true,
            ..NONE
        };
        // Dominio: VirusTotal sin clave y AbuseIPDB no aplicable. Ningún paso toca la red.
        let summary = engine
            .run_threat(id, "example.com", request, |_| {})
            .await
            .unwrap();
        let reason = |step: Step| {
            summary
                .steps
                .iter()
                .find(|s| s.step == step)
                .map(|s| s.outcome.clone())
        };
        assert_eq!(
            reason(Step::VirusTotal),
            Some(StepOutcome::Skipped {
                reason: SkipReason::ApiKeyMissing {
                    service: "virustotal".into()
                }
            })
        );
        assert_eq!(
            reason(Step::AbuseIpdb),
            Some(StepOutcome::Skipped {
                reason: SkipReason::NotApplicable
            })
        );
    }
}
