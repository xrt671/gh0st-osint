//! Módulo Email Intelligence: una dirección de correo o la configuración de correo de un dominio.
//!
//! - Análisis de la dirección (local, sin red).
//! - Configuración de correo del dominio: MX, SPF, DMARC, MTA-STS, TLS-RPT, BIMI (DNS).
//! - DKIM por selectores habituales (DNS; muchas consultas, se puede desactivar).
//! - Exposición en filtraciones con la API oficial de Have I Been Pwned (clave del usuario).
//!
//! Y, aparte, la comprobación de contraseñas por k-anonymity (`check_pwned_password`), que no
//! deja rastro en la investigación.

use std::sync::Arc;

use ghost_core::entity::CanonicalError;
use ghost_core::{EntityRef, InvestigationId};
use ghost_secrets::SecretKey;
use ghost_sources::{dns, email, hibp, mail};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::jobs::{JobEvent, JobSummary, SkipReason, Step};
use crate::runner::{Emit, skip, step, with_source};
use crate::{Engine, EngineError};

pub const MODULE: &str = "email";

/// Qué partes del módulo ejecutar. El análisis de la dirección es local y siempre se hace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct EmailRequest {
    pub mail_dns: bool,
    pub dkim: bool,
    pub breaches: bool,
}

/// Resultado de comprobar una contraseña. No se guarda en ningún sitio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct PasswordExposure {
    /// Veces que aparece en filtraciones conocidas (0 = ninguna; satura en `u32::MAX`).
    pub count: u32,
}

/// Entrada del módulo: una dirección (con `@`) o un dominio.
pub fn parse_target(input: &str) -> Result<EntityRef, EngineError> {
    if input.contains('@') {
        EntityRef::email(input).map_err(EngineError::InvalidEmail)
    } else {
        Ok(EntityRef::domain(input)?)
    }
}

impl Engine {
    pub async fn run_email(
        &self,
        investigation: InvestigationId,
        input: &str,
        request: EmailRequest,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let target = parse_target(input)?;
        let is_email = target.kind() == ghost_core::EntityKind::Email;
        let domain = if is_email {
            email::domain_of(&target)
                .ok_or(EngineError::InvalidEmail(CanonicalError::InvalidEmail))?
        } else {
            target.clone()
        };
        if !is_email && !(request.mail_dns || request.dkim) {
            return Err(EngineError::NothingToDo);
        }
        let breaches = is_email && request.breaches;
        // La clave se lee antes de empezar; nunca sale del motor.
        let api_key = if breaches {
            self.secret(SecretKey::HibpApiKey).await?
        } else {
            None
        };
        let params = json!({ "mailDns": request.mail_dns, "dkim": request.dkim,
                             "breaches": request.breaches });
        let emit: Emit = Arc::new(emit);
        self.run_job(
            investigation,
            MODULE,
            target.clone(),
            params,
            emit,
            |ctx| async move {
                let selectors = email::dkim_selectors();
                let breach_step = async {
                    match api_key {
                        None if breaches && ctx.profile.allows(hibp::SOURCE.class) => skip(
                            &ctx,
                            Step::Breaches,
                            SkipReason::ApiKeyMissing {
                                service: "hibp".into(),
                            },
                        ),
                        key => {
                            step(
                                Arc::clone(&ctx),
                                Step::Breaches,
                                hibp::SOURCE.class,
                                breaches,
                                |c| async move {
                                    let key = key.unwrap_or_default();
                                    with_source(
                                        &c,
                                        Step::Breaches,
                                        hibp::SOURCE,
                                        hibp::collect_breaches(&c.net, &c.target, &key, &c.cancel),
                                    )
                                    .await
                                },
                            )
                            .await
                        }
                    }
                };
                let (address, mail_dns, dkim, breach) = tokio::join!(
                    step(
                        Arc::clone(&ctx),
                        Step::EmailAddress,
                        email::SOURCE.class,
                        is_email,
                        |c| async move {
                            let outcome = email::analyze(&c.target, &ghost_net::now());
                            with_source(&c, Step::EmailAddress, email::SOURCE, async {
                                Ok(outcome)
                            })
                            .await
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::MailDns,
                        dns::SOURCE.class,
                        request.mail_dns,
                        |c| {
                            let domain = domain.clone();
                            async move {
                                with_source(
                                    &c,
                                    Step::MailDns,
                                    dns::SOURCE,
                                    mail::collect(&c.net, &domain, &c.cancel),
                                )
                                .await
                            }
                        }
                    ),
                    step(
                        Arc::clone(&ctx),
                        Step::Dkim,
                        dns::SOURCE.class,
                        request.dkim,
                        |c| {
                            let domain = domain.clone();
                            async move {
                                with_source(
                                    &c,
                                    Step::Dkim,
                                    dns::SOURCE,
                                    mail::collect_dkim(&c.net, &domain, &selectors, &c.cancel),
                                )
                                .await
                            }
                        }
                    ),
                    breach_step,
                );
                vec![address, mail_dns, dkim, breach]
            },
        )
        .await
    }

    /// Comprueba una contraseña con Pwned Passwords por k-anonymity. Solo sale del equipo el
    /// prefijo de 5 caracteres de su SHA-1; no se registra ni se guarda nada.
    pub async fn check_pwned_password(
        &self,
        password: String,
    ) -> Result<PasswordExposure, EngineError> {
        if password.is_empty() || password.len() > 1024 {
            return Err(EngineError::InvalidPassword);
        }
        let (job, cancel) = self.register_job();
        let result = hibp::pwned_password_count(&self.net(), &password, &cancel).await;
        self.unregister_job(job);
        drop(password);
        match result {
            Ok(count) => Ok(PasswordExposure {
                count: u32::try_from(count).unwrap_or(u32::MAX),
            }),
            Err(ghost_sources::SourceError::Net(error)) => Err(EngineError::Net(error)),
            Err(error) => Err(EngineError::Internal(error.to_string())),
        }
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
        let engine = Engine::new(ws, "GH0ST-test")
            .unwrap()
            .with_secret_store(Arc::new(ghost_secrets::MemoryStore::default()));
        (dir, engine, id)
    }

    #[test]
    fn targets_are_emails_or_domains() {
        assert_eq!(
            parse_target("Ana@Example.com").unwrap().key(),
            "email:ana@example.com"
        );
        assert_eq!(
            parse_target("example.com").unwrap().key(),
            "domain:example.com"
        );
        assert!(matches!(
            parse_target("ana@"),
            Err(EngineError::InvalidEmail(_))
        ));
        assert!(matches!(
            parse_target("no válido"),
            Err(EngineError::InvalidInput(_))
        ));
    }

    /// Con perfil estricto y sin clave: el análisis local se hace, el DNS se bloquea y las
    /// filtraciones se omiten con un motivo explícito, sin tocar la red.
    #[tokio::test]
    async fn local_analysis_runs_and_missing_key_is_reported() {
        let (_dir, engine, id) = engine(OpsecProfile::Strict);
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let request = EmailRequest {
            mail_dns: true,
            dkim: true,
            breaches: true,
        };
        let summary = engine
            .run_email(id, "info+web@example.com", request, move |e| {
                sink.lock().unwrap().push(e)
            })
            .await
            .unwrap();
        assert_eq!(summary.status, RunStatus::Partial);
        let outcome = |s: Step| {
            summary
                .steps
                .iter()
                .find(|r| r.step == s)
                .map(|r| r.outcome.clone())
                .unwrap()
        };
        assert!(matches!(
            outcome(Step::EmailAddress),
            StepOutcome::Completed { .. }
        ));
        assert!(matches!(
            outcome(Step::MailDns),
            StepOutcome::Skipped {
                reason: SkipReason::OpsecBlocked { .. }
            }
        ));
        assert_eq!(
            outcome(Step::Breaches),
            StepOutcome::Skipped {
                reason: SkipReason::ApiKeyMissing {
                    service: "hibp".into()
                }
            }
        );
        let view = engine
            .workspace()
            .email_view(id, "info+web@example.com")
            .unwrap();
        assert!(view.address.iter().any(|f| f.value == "role"));
    }

    #[tokio::test]
    async fn domains_need_a_dns_step_and_passwords_are_validated() {
        let (_dir, engine, id) = engine(OpsecProfile::Standard);
        let none = EmailRequest {
            mail_dns: false,
            dkim: false,
            breaches: true,
        };
        assert!(matches!(
            engine.run_email(id, "example.com", none, |_| {}).await,
            Err(EngineError::NothingToDo)
        ));
        assert!(matches!(
            engine.check_pwned_password(String::new()).await,
            Err(EngineError::InvalidPassword)
        ));
    }
}
