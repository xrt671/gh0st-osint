//! Módulo Certificate Intelligence: certificados de un dominio.
//!
//! - Certificate Transparency (pasivo): todos los certificados vigentes emitidos para el
//!   dominio (y, si se pide, sus subdominios), leídos completos.
//! - Handshake TLS (contacto directo, solo con perfil activo): el certificado que el servidor
//!   presenta hoy, su cadena y si es de confianza.
//!
//! Los dos convergen en la misma entidad (huella SHA-256), así que se ve si el certificado
//! servido está en los logs públicos.

use std::sync::Arc;

use ghost_core::{EntityRef, InvestigationId};
use ghost_sources::{certs, ct, tls};
use serde::Deserialize;
use serde_json::json;

use crate::jobs::{JobEvent, JobSummary, Step};
use crate::runner::{Emit, step, with_fallback, with_source};
use crate::{Engine, EngineError};

pub const MODULE: &str = "certificate";

/// Qué partes del módulo ejecutar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct CertificateRequest {
    /// Inventario en Certificate Transparency.
    pub certificate_transparency: bool,
    /// Incluir en el inventario los certificados de los subdominios.
    pub include_subdomains: bool,
    /// Handshake TLS con el servidor (contacto directo).
    pub tls: bool,
    /// Puerto del handshake (443 por defecto).
    pub port: u16,
}

impl Engine {
    pub async fn run_certificate(
        &self,
        investigation: InvestigationId,
        input: &str,
        request: CertificateRequest,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let domain = EntityRef::domain(input)?;
        if !(request.certificate_transparency || request.tls) {
            return Err(EngineError::NothingToDo);
        }
        if request.tls && request.port == 0 {
            return Err(EngineError::InvalidPort);
        }
        let params = json!({
            "certificateTransparency": request.certificate_transparency,
            "includeSubdomains": request.include_subdomains,
            "tls": request.tls,
            "port": request.port,
        });
        let emit: Emit = Arc::new(emit);
        self.run_job(
            investigation,
            MODULE,
            domain,
            params,
            emit,
            |ctx| async move {
                let subdomains = request.include_subdomains;
                let (ct_step, tls_step) = tokio::join!(
                    step(
                        Arc::clone(&ctx),
                        Step::CertificateTransparency,
                        ct::CERTSPOTTER.class,
                        request.certificate_transparency,
                        |c| async move {
                            with_fallback(
                                &c,
                                Step::CertificateTransparency,
                                (
                                    ct::CERTSPOTTER,
                                    certs::collect_certspotter(
                                        &c.net, &c.target, subdomains, &c.cancel,
                                    ),
                                ),
                                (
                                    ct::CRTSH,
                                    certs::collect_crtsh(&c.net, &c.target, subdomains, &c.cancel),
                                ),
                            )
                            .await
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::Tls,
                        tls::SOURCE.class,
                        request.tls,
                        |c| async move {
                            with_source(
                                &c,
                                Step::Tls,
                                tls::SOURCE,
                                tls::collect(&c.net, &c.target, request.port, &c.cancel),
                            )
                            .await
                        }
                    ),
                );
                vec![ct_step, tls_step]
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
    use crate::jobs::{SkipReason, StepOutcome};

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
    async fn validates_input_before_touching_the_network() {
        let (_dir, engine, id) = engine(OpsecProfile::Active);
        let all = CertificateRequest {
            certificate_transparency: true,
            include_subdomains: false,
            tls: true,
            port: 443,
        };
        assert!(matches!(
            engine.run_certificate(id, "192.0.2.1", all, |_| {}).await,
            Err(EngineError::InvalidInput(_))
        ));
        let none = CertificateRequest {
            certificate_transparency: false,
            tls: false,
            ..all
        };
        assert!(matches!(
            engine
                .run_certificate(id, "example.com", none, |_| {})
                .await,
            Err(EngineError::NothingToDo)
        ));
        let bad_port = CertificateRequest { port: 0, ..all };
        assert!(matches!(
            engine
                .run_certificate(id, "example.com", bad_port, |_| {})
                .await,
            Err(EngineError::InvalidPort)
        ));
    }

    /// Con el perfil estándar el handshake (contacto directo) se bloquea sin conectar.
    #[tokio::test]
    async fn direct_contact_is_blocked_by_the_standard_profile() {
        let (_dir, engine, id) = engine(OpsecProfile::Standard);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let request = CertificateRequest {
            certificate_transparency: false,
            include_subdomains: false,
            tls: true,
            port: 443,
        };
        let summary = engine
            .run_certificate(id, "example.com", request, move |e| {
                sink.lock().unwrap().push(e)
            })
            .await
            .unwrap();
        assert_eq!(summary.status, RunStatus::Error);
        let tls = summary.steps.iter().find(|s| s.step == Step::Tls).unwrap();
        assert!(matches!(
            tls.outcome,
            StepOutcome::Skipped {
                reason: SkipReason::OpsecBlocked { .. }
            }
        ));
        assert!(
            !events
                .lock()
                .unwrap()
                .iter()
                .any(|e| matches!(e, JobEvent::StepStarted { .. }))
        );
    }
}
