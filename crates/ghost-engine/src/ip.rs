//! Módulo IP Intelligence: registro (RIR), sistema autónomo, DNS inverso y geolocalización.
//!
//! Solo se investigan direcciones públicas: una IP privada, reservada o de documentación no
//! existe en Internet y consultarla filtraría información sin obtener nada.

use std::net::IpAddr;
use std::sync::Arc;

use ghost_core::entity::CanonicalError;
use ghost_core::ip::{IpScope, ip_scope};
use ghost_core::{EntityRef, InvestigationId};
use ghost_sources::{asn, geo, ptr, rdap_ip};
use serde::Deserialize;
use serde_json::json;

use crate::jobs::{JobEvent, JobSummary, SkipReason, Step, StepReport};
use crate::runner::{Emit, skip, step, with_fallback, with_source};
use crate::{Engine, EngineError};

pub const MODULE: &str = "ip";

/// Qué partes del módulo ejecutar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct IpRequest {
    pub registration: bool,
    pub asn: bool,
    pub reverse_dns: bool,
    pub geolocation: bool,
}

/// Valida la entrada: una dirección IP pública.
pub fn parse_public_ip(input: &str) -> Result<IpAddr, CanonicalError> {
    let value = input.trim();
    let value = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .unwrap_or(value);
    let ip: IpAddr = value.parse().map_err(|_| CanonicalError::InvalidIp)?;
    match ip_scope(ip) {
        IpScope::Public => Ok(ip),
        _ => Err(CanonicalError::NonPublicIp),
    }
}

impl Engine {
    /// Investiga una dirección IP pública.
    pub async fn run_ip(
        &self,
        investigation: InvestigationId,
        input: &str,
        request: IpRequest,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let ip = parse_public_ip(input).map_err(EngineError::InvalidIp)?;
        if !(request.registration || request.asn || request.reverse_dns || request.geolocation) {
            return Err(EngineError::NothingToDo);
        }
        let geo_db = if request.geolocation {
            match self.geo_database().await {
                Ok(db) => db,
                Err(error) => {
                    tracing::warn!(%error, "base de geolocalización no disponible");
                    None
                }
            }
        } else {
            None
        };
        let params = json!({ "registration": request.registration, "asn": request.asn,
                             "reverseDns": request.reverse_dns, "geolocation": request.geolocation });
        let emit: Emit = Arc::new(emit);
        self.run_job(
            investigation,
            MODULE,
            EntityRef::from_ip(ip),
            params,
            emit,
            |ctx| async move {
                let geolocation = async {
                    match geo_db {
                        None if request.geolocation && ctx.profile.allows(geo::SOURCE.class) => {
                            skip(&ctx, Step::Geolocation, SkipReason::GeoDatabaseMissing)
                        }
                        db => {
                            step(
                                Arc::clone(&ctx),
                                Step::Geolocation,
                                geo::SOURCE.class,
                                request.geolocation,
                                |c| async move {
                                    let lookup = async {
                                        match db {
                                            Some(db) => db.lookup(ip, &ghost_net::now()),
                                            None => Err(ghost_sources::SourceError::Unsupported(
                                                ghost_core::tr!(
                                                    "sin base de geolocalización",
                                                    "no geolocation database"
                                                ),
                                            )),
                                        }
                                    };
                                    with_source(&c, Step::Geolocation, geo::SOURCE, lookup).await
                                },
                            )
                            .await
                        }
                    }
                };
                let (registration, asn_step, reverse, geolocation): (
                    StepReport,
                    StepReport,
                    StepReport,
                    StepReport,
                ) = tokio::join!(
                    step(
                        Arc::clone(&ctx),
                        Step::Registration,
                        rdap_ip::SOURCE.class,
                        request.registration,
                        |c| async move {
                            with_source(
                                &c,
                                Step::Registration,
                                rdap_ip::SOURCE,
                                rdap_ip::collect(&c.net, ip, &c.cancel),
                            )
                            .await
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::Asn,
                        asn::CYMRU.class,
                        request.asn,
                        |c| async move {
                            with_fallback(
                                &c,
                                Step::Asn,
                                (asn::CYMRU, asn::collect_cymru(&c.net, ip, &c.cancel)),
                                (asn::RIPESTAT, asn::collect_ripestat(&c.net, ip, &c.cancel)),
                            )
                            .await
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::ReverseDns,
                        ptr::SOURCE.class,
                        request.reverse_dns,
                        |c| async move {
                            with_source(
                                &c,
                                Step::ReverseDns,
                                ptr::SOURCE,
                                ptr::collect(&c.net, ip, &c.cancel),
                            )
                            .await
                        }
                    ),
                    geolocation,
                );
                vec![registration, asn_step, reverse, geolocation]
            },
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use ghost_core::{NewInvestigation, OpsecProfile};
    use ghost_store::{RunStatus, Workspace};

    use super::*;
    use crate::jobs::StepOutcome;

    fn engine(profile: OpsecProfile) -> (tempfile::TempDir, Engine, InvestigationId) {
        let dir = tempfile::tempdir().unwrap();
        let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
        let id = ws
            .create(&NewInvestigation {
                name: "Test".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: profile,
            })
            .unwrap()
            .id;
        (dir, Engine::new(ws, "GH0ST-test").unwrap(), id)
    }

    const ALL: IpRequest = IpRequest {
        registration: true,
        asn: true,
        reverse_dns: true,
        geolocation: true,
    };

    #[test]
    fn only_public_addresses_are_accepted() {
        assert!(parse_public_ip(" 8.8.8.8 ").is_ok());
        assert!(parse_public_ip("[2606:4700:4700::1111]").is_ok());
        assert_eq!(
            parse_public_ip("10.0.0.1"),
            Err(CanonicalError::NonPublicIp)
        );
        assert_eq!(
            parse_public_ip("192.0.2.1"),
            Err(CanonicalError::NonPublicIp)
        );
        assert_eq!(
            parse_public_ip("example.com"),
            Err(CanonicalError::InvalidIp)
        );
    }

    #[tokio::test]
    async fn rejects_private_addresses_before_touching_the_network() {
        let (_dir, engine, id) = engine(OpsecProfile::Standard);
        let result = engine.run_ip(id, "192.168.1.1", ALL, |_| {}).await;
        assert!(matches!(
            result,
            Err(EngineError::InvalidIp(CanonicalError::NonPublicIp))
        ));
        let none = IpRequest {
            registration: false,
            asn: false,
            reverse_dns: false,
            geolocation: false,
        };
        assert!(matches!(
            engine.run_ip(id, "8.8.8.8", none, |_| {}).await,
            Err(EngineError::NothingToDo)
        ));
    }

    /// Sin base instalada, la geolocalización se omite con un motivo explícito; con el perfil
    /// estricto, el DNS inverso se bloquea sin consultar nada.
    #[tokio::test]
    async fn missing_database_and_strict_profile_are_reported() {
        let (_dir, engine, id) = engine(OpsecProfile::Strict);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let request = IpRequest {
            registration: false,
            asn: false,
            reverse_dns: true,
            geolocation: true,
        };
        let summary = engine
            .run_ip(id, "8.8.8.8", request, move |e| {
                sink.lock().unwrap().push(e)
            })
            .await
            .unwrap();
        assert_eq!(summary.status, RunStatus::Error);
        let outcome = |step: Step| {
            summary
                .steps
                .iter()
                .find(|s| s.step == step)
                .map(|s| s.outcome.clone())
                .unwrap()
        };
        assert!(matches!(
            outcome(Step::ReverseDns),
            StepOutcome::Skipped {
                reason: SkipReason::OpsecBlocked { .. }
            }
        ));
        assert_eq!(
            outcome(Step::Geolocation),
            StepOutcome::Skipped {
                reason: SkipReason::GeoDatabaseMissing
            }
        );
        assert!(
            !events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, JobEvent::StepStarted { .. }))
        );
        assert!(!engine.geo_status().installed);
    }
}
