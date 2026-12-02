//! Ciclo común de una tarea de recolección, compartido por todos los módulos.
//!
//! Un módulo solo decide qué pasos ejecutar y con qué fuentes. El ciclo (registrar la
//! ejecución, aplicar el perfil OPSEC a cada paso, probar la alternativa si la fuente principal
//! falla, guardar cada resultado con su procedencia, notificar el progreso, cerrar la ejecución
//! y permitir la cancelación) es el mismo para todos.

use std::future::Future;
use std::sync::Arc;

use ghost_core::opsec::SourceClass;
use ghost_core::provenance::{SourceInfo, SourceOutcome};
use ghost_core::{EntityRef, InvestigationId, OpsecProfile};
use ghost_net::{CancellationToken, Net};
use ghost_sources::SourceError;
use ghost_store::Workspace;

use crate::jobs::{
    JobEvent, JobSummary, SkipReason, Step, StepOutcome, StepReport, overall_status,
};
use crate::{Engine, EngineError, blocking};

pub(crate) type Emit = Arc<dyn Fn(JobEvent) + Send + Sync>;

/// Contexto compartido por los pasos de una ejecución.
pub(crate) struct Run {
    pub workspace: Arc<Workspace>,
    pub net: Arc<Net>,
    pub investigation: InvestigationId,
    pub run: uuid::Uuid,
    pub profile: OpsecProfile,
    /// Entidad de entrada (ya validada y normalizada).
    pub target: EntityRef,
    pub cancel: CancellationToken,
    pub emit: Emit,
}

impl Engine {
    /// Ejecuta una tarea completa: registra la ejecución, corre los pasos que devuelve `steps`
    /// y la cierra con su estado global.
    pub(crate) async fn run_job<F, Fut>(
        &self,
        investigation: InvestigationId,
        module: &'static str,
        target: EntityRef,
        params: serde_json::Value,
        emit: Emit,
        steps: F,
    ) -> Result<JobSummary, EngineError>
    where
        F: FnOnce(Arc<Run>) -> Fut,
        Fut: Future<Output = Vec<StepReport>>,
    {
        let profile = blocking(&self.workspace, move |ws| ws.opsec_profile(investigation)).await?;
        let input = target.clone();
        let run = blocking(&self.workspace, move |ws| {
            ws.begin_run(investigation, module, &input, &params)
        })
        .await?;

        let (job, cancel) = self.register_job();
        emit(JobEvent::Started {
            job_id: job.to_string(),
            run_id: run.to_string(),
            target: target.canonical().to_owned(),
        });
        tracing::info!(%job, module, target = target.canonical(), profile = profile.as_str(), "tarea: inicio");

        let ctx = Arc::new(Run {
            workspace: Arc::clone(&self.workspace),
            net: self.net(),
            investigation,
            run,
            profile,
            target: target.clone(),
            cancel,
            emit: Arc::clone(&emit),
        });
        let steps = steps(ctx).await;
        self.unregister_job(job);

        let status = overall_status(&steps);
        let summary = serde_json::to_value(&steps).unwrap_or_default();
        blocking(&self.workspace, move |ws| {
            ws.finish_run(investigation, run, status, &summary)
        })
        .await?;
        emit(JobEvent::Finished { status });
        tracing::info!(%job, module, status = status.as_str(), "tarea: fin");

        Ok(JobSummary {
            job_id: job.to_string(),
            run_id: run.to_string(),
            target: target.canonical().to_owned(),
            status,
            steps,
        })
    }
}

/// Paso de una tarea. `class` es la clase OPSEC de todas sus fuentes (principal y alternativa).
pub(crate) async fn step<F, Fut>(
    ctx: Arc<Run>,
    step: Step,
    class: SourceClass,
    requested: bool,
    body: F,
) -> StepReport
where
    F: FnOnce(Arc<Run>) -> Fut,
    Fut: Future<Output = StepOutcome>,
{
    if !requested {
        return StepReport {
            step,
            outcome: StepOutcome::Skipped {
                reason: SkipReason::NotRequested,
            },
        };
    }
    if !ctx.profile.allows(class) {
        return skip(
            &ctx,
            step,
            SkipReason::OpsecBlocked {
                profile: ctx.profile,
                class,
            },
        );
    }
    let outcome = body(Arc::clone(&ctx)).await;
    StepReport { step, outcome }
}

/// Paso omitido por un motivo que el analista debe ver.
pub(crate) fn skip(ctx: &Run, step: Step, reason: SkipReason) -> StepReport {
    (ctx.emit)(JobEvent::StepSkipped {
        step,
        reason: reason.clone(),
    });
    StepReport {
        step,
        outcome: StepOutcome::Skipped { reason },
    }
}

pub(crate) async fn with_source(
    ctx: &Run,
    step: Step,
    source: SourceInfo,
    collect: impl Future<Output = Result<SourceOutcome, SourceError>>,
) -> StepOutcome {
    (ctx.emit)(JobEvent::StepStarted {
        step,
        source: source.name.to_owned(),
    });
    match collect.await {
        Ok(outcome) => store(ctx, step, outcome).await,
        Err(error) => fail(ctx, step, source, &error),
    }
}

pub(crate) async fn with_fallback(
    ctx: &Run,
    step: Step,
    (primary, primary_collect): (
        SourceInfo,
        impl Future<Output = Result<SourceOutcome, SourceError>>,
    ),
    (secondary, secondary_collect): (
        SourceInfo,
        impl Future<Output = Result<SourceOutcome, SourceError>>,
    ),
) -> StepOutcome {
    (ctx.emit)(JobEvent::StepStarted {
        step,
        source: primary.name.to_owned(),
    });
    match primary_collect.await {
        Ok(outcome) => store(ctx, step, outcome).await,
        Err(error) if error.is_cancelled() => StepOutcome::Cancelled,
        Err(error) => {
            tracing::info!(step = step.as_str(), %error, "fuente principal fallida; alternativa");
            (ctx.emit)(JobEvent::StepFallback {
                step,
                from: primary.name.to_owned(),
                to: secondary.name.to_owned(),
                reason: error.to_string(),
            });
            match secondary_collect.await {
                Ok(mut outcome) => {
                    outcome.warnings.insert(
                        0,
                        format!(
                            "{} no disponible ({error}); se usó {}.",
                            primary.name, secondary.name
                        ),
                    );
                    store(ctx, step, outcome).await
                }
                Err(second) => {
                    if second.is_cancelled() {
                        return StepOutcome::Cancelled;
                    }
                    let combined = SourceError::AllFailed(format!(
                        "{}: {error} · {}: {second}",
                        primary.name, secondary.name
                    ));
                    fail(ctx, step, secondary, &combined)
                }
            }
        }
    }
}

async fn store(ctx: &Run, step: Step, outcome: SourceOutcome) -> StepOutcome {
    let source = outcome.source.name.to_owned();
    let warnings = outcome.warnings.clone();
    let notes = outcome.notes.clone();
    let (investigation, run) = (ctx.investigation, ctx.run);
    match blocking(&ctx.workspace, move |ws| {
        ws.ingest(investigation, run, &outcome)
    })
    .await
    {
        Ok(stats) => {
            (ctx.emit)(JobEvent::StepFinished {
                step,
                source: source.clone(),
                stats,
                warnings: warnings.clone(),
                notes: notes.clone(),
            });
            StepOutcome::Completed {
                source,
                stats,
                warnings,
                notes,
            }
        }
        Err(error) => {
            tracing::error!(%error, step = step.as_str(), "no se pudo guardar el resultado");
            let message = format!("no se pudo guardar el resultado: {error}");
            (ctx.emit)(JobEvent::StepFailed {
                step,
                source: source.clone(),
                code: "storage".into(),
                message: message.clone(),
            });
            StepOutcome::Failed {
                source,
                code: "storage".into(),
                message,
            }
        }
    }
}

fn fail(ctx: &Run, step: Step, source: SourceInfo, error: &SourceError) -> StepOutcome {
    if error.is_cancelled() {
        return StepOutcome::Cancelled;
    }
    let (code, message) = (error.code().to_owned(), error.to_string());
    (ctx.emit)(JobEvent::StepFailed {
        step,
        source: source.name.to_owned(),
        code: code.clone(),
        message: message.clone(),
    });
    StepOutcome::Failed {
        source: source.name.to_owned(),
        code,
        message,
    }
}
