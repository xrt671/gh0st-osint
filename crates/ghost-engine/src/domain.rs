//! Módulo Domain Intelligence.

use std::sync::Arc;

use ghost_core::EntityRef;
use ghost_core::InvestigationId;
use ghost_sources::{ct, dns, rdap, whois};
use serde::Deserialize;
use serde_json::json;

use crate::jobs::{JobEvent, JobSummary, Step};
use crate::runner::{Emit, step, with_fallback, with_source};
use crate::{Engine, EngineError};

pub const MODULE: &str = "domain";

/// Qué partes del módulo ejecutar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct DomainRequest {
    pub dns: bool,
    pub registration: bool,
    pub certificate_transparency: bool,
}

impl Engine {
    /// Investiga un dominio. Devuelve cuando todos los pasos han terminado (o se ha cancelado);
    /// el progreso se notifica con `emit`.
    pub async fn run_domain(
        &self,
        investigation: InvestigationId,
        input: &str,
        request: DomainRequest,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let domain = EntityRef::domain(input)?;
        if !(request.dns || request.registration || request.certificate_transparency) {
            return Err(EngineError::NothingToDo);
        }
        let params = json!({ "dns": request.dns, "registration": request.registration,
                             "certificateTransparency": request.certificate_transparency });
        let emit: Emit = Arc::new(emit);
        self.run_job(
            investigation,
            MODULE,
            domain,
            params,
            emit,
            |ctx| async move {
                let (dns_step, registration_step, ct_step) = tokio::join!(
                    step(
                        Arc::clone(&ctx),
                        Step::Dns,
                        dns::SOURCE.class,
                        request.dns,
                        |c| async move {
                            with_source(
                                &c,
                                Step::Dns,
                                dns::SOURCE,
                                dns::collect(&c.net, &c.target, &c.cancel),
                            )
                            .await
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::Registration,
                        rdap::SOURCE.class,
                        request.registration,
                        |c| async move {
                            with_fallback(
                                &c,
                                Step::Registration,
                                (rdap::SOURCE, rdap::collect(&c.net, &c.target, &c.cancel)),
                                (whois::SOURCE, whois::collect(&c.net, &c.target, &c.cancel)),
                            )
                            .await
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::CertificateTransparency,
                        ct::CRTSH.class,
                        request.certificate_transparency,
                        |c| async move {
                            with_fallback(
                                &c,
                                Step::CertificateTransparency,
                                (ct::CRTSH, ct::collect_crtsh(&c.net, &c.target, &c.cancel)),
                                (
                                    ct::CERTSPOTTER,
                                    ct::collect_certspotter(&c.net, &c.target, &c.cancel),
                                ),
                            )
                            .await
                        }
                    ),
                );
                vec![dns_step, registration_step, ct_step]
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

    use crate::jobs::{SkipReason, StepOutcome};

    use super::*;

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

    #[tokio::test]
    async fn rejects_invalid_domains_before_touching_the_network() {
        let (_dir, engine, id) = engine(OpsecProfile::Standard);
        let all = DomainRequest {
            dns: true,
            registration: true,
            certificate_transparency: true,
        };
        let result = engine.run_domain(id, "not a domain", all, |_| {}).await;
        assert!(matches!(result, Err(EngineError::InvalidInput(_))));
        let none = DomainRequest {
            dns: false,
            registration: false,
            certificate_transparency: false,
        };
        assert!(matches!(
            engine.run_domain(id, "example.com", none, |_| {}).await,
            Err(EngineError::NothingToDo)
        ));
    }

    /// Con el perfil estricto, el paso DNS se omite sin enviar ninguna consulta.
    #[tokio::test]
    async fn strict_profile_blocks_dns_without_network_access() {
        let (_dir, engine, id) = engine(OpsecProfile::Strict);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let request = DomainRequest {
            dns: true,
            registration: false,
            certificate_transparency: false,
        };
        let summary = engine
            .run_domain(id, "example.com", request, move |e| {
                sink.lock().unwrap().push(e)
            })
            .await
            .unwrap();

        assert_eq!(summary.status, RunStatus::Error);
        assert!(matches!(
            summary.steps[0].outcome,
            StepOutcome::Skipped {
                reason: SkipReason::OpsecBlocked {
                    profile: OpsecProfile::Strict,
                    ..
                }
            }
        ));
        let events = events.lock().unwrap();
        assert!(matches!(events.first(), Some(JobEvent::Started { .. })));
        assert!(events.iter().any(|e| matches!(
            e,
            JobEvent::StepSkipped {
                step: Step::Dns,
                ..
            }
        )));
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, JobEvent::StepStarted { .. }))
        );
        assert!(matches!(
            events.last(),
            Some(JobEvent::Finished {
                status: RunStatus::Error
            })
        ));

        // La ejecución queda registrada con su estado.
        let view = engine.workspace().domain_view(id, "example.com").unwrap();
        assert_eq!(view.runs[0].status, "error");
    }

    #[test]
    fn invalid_proxy_settings_are_rejected_and_not_saved() {
        let (_dir, engine, _id) = engine(OpsecProfile::Standard);
        let bad = ghost_core::settings::NetworkSettings {
            proxy_url: Some("ftp://x".into()),
            ..Default::default()
        };
        assert!(engine.set_network_settings(bad).is_err());
        assert_eq!(engine.network_settings().unwrap(), Default::default());
    }

    #[test]
    fn cancelling_an_unknown_job_reports_false() {
        let (_dir, engine, _id) = engine(OpsecProfile::Standard);
        assert!(!engine.cancel(uuid::Uuid::now_v7()));
    }
}
