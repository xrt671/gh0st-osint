//! Eventos de progreso y resumen de las tareas.

use ghost_core::OpsecProfile;
use ghost_core::opsec::SourceClass;
use ghost_store::{IngestStats, RunStatus};
use serde::Serialize;

/// Paso de un módulo. Cada paso puede usar una fuente principal y alternativas.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum Step {
    Dns,
    Registration,
    CertificateTransparency,
    /// Sistema autónomo y prefijo BGP de una IP.
    Asn,
    ReverseDns,
    Geolocation,
    /// Handshake TLS con el servidor del objetivo (contacto directo).
    Tls,
    /// Análisis local de una dirección de correo.
    EmailAddress,
    /// MX, SPF, DMARC, MTA-STS, TLS-RPT y BIMI.
    MailDns,
    /// Selectores DKIM habituales.
    Dkim,
    /// Exposición en filtraciones (Have I Been Pwned).
    Breaches,
    /// Metadatos de un archivo local.
    FileMetadata,
    /// Registro LEI (GLEIF).
    Lei,
    /// Datos públicos de Wikidata.
    Wikidata,
    /// Threat intelligence: VirusTotal.
    #[serde(rename = "virustotal")]
    VirusTotal,
    /// Threat intelligence: abuse.ch (URLhaus, ThreatFox, MalwareBazaar).
    #[serde(rename = "abusech")]
    AbuseCh,
    /// Threat intelligence: AbuseIPDB.
    #[serde(rename = "abuseipdb")]
    AbuseIpdb,
    /// Threat intelligence: AlienVault OTX.
    Otx,
    /// Threat intelligence: GreyNoise Community.
    #[serde(rename = "greynoise")]
    GreyNoise,
    /// Threat intelligence: Shodan InternetDB.
    #[serde(rename = "internetdb")]
    InternetDb,
    /// Lista de nodos de salida de Tor.
    TorExit,
    /// Threat intelligence: fuentes personalizadas (Ajustes).
    #[serde(rename = "custom")]
    CustomSources,
}

impl Step {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Registration => "registration",
            Self::CertificateTransparency => "certificate_transparency",
            Self::Asn => "asn",
            Self::ReverseDns => "reverse_dns",
            Self::Geolocation => "geolocation",
            Self::Tls => "tls",
            Self::EmailAddress => "email_address",
            Self::MailDns => "mail_dns",
            Self::Dkim => "dkim",
            Self::Breaches => "breaches",
            Self::FileMetadata => "file_metadata",
            Self::Lei => "lei",
            Self::Wikidata => "wikidata",
            Self::VirusTotal => "virustotal",
            Self::AbuseCh => "abusech",
            Self::AbuseIpdb => "abuseipdb",
            Self::Otx => "otx",
            Self::GreyNoise => "greynoise",
            Self::InternetDb => "internetdb",
            Self::TorExit => "tor_exit",
            Self::CustomSources => "custom",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SkipReason {
    /// El perfil OPSEC de la investigación no permite esta clase de fuente.
    OpsecBlocked {
        profile: OpsecProfile,
        class: SourceClass,
    },
    NotRequested,
    /// No hay base de geolocalización instalada (se instala en Ajustes).
    GeoDatabaseMissing,
    /// El servicio necesita una clave de API que no está configurada (se configura en Ajustes).
    ApiKeyMissing {
        service: String,
    },
    /// La fuente no admite este tipo de indicador (p. ej. AbuseIPDB con un dominio).
    NotApplicable,
}

/// Evento de progreso enviado a la interfaz mientras la tarea avanza.
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(
    tag = "type",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum JobEvent {
    Started {
        job_id: String,
        run_id: String,
        target: String,
    },
    StepStarted {
        step: Step,
        source: String,
    },
    /// La fuente principal falló y se intenta la alternativa.
    StepFallback {
        step: Step,
        from: String,
        to: String,
        reason: String,
    },
    StepFinished {
        step: Step,
        source: String,
        stats: IngestStats,
        warnings: Vec<String>,
        notes: Vec<String>,
    },
    StepFailed {
        step: Step,
        source: String,
        code: String,
        message: String,
    },
    StepSkipped {
        step: Step,
        reason: SkipReason,
    },
    Finished {
        status: RunStatus,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(
    tag = "result",
    rename_all = "snake_case",
    rename_all_fields = "camelCase"
)]
pub enum StepOutcome {
    Completed {
        source: String,
        stats: IngestStats,
        warnings: Vec<String>,
        notes: Vec<String>,
    },
    Failed {
        source: String,
        code: String,
        message: String,
    },
    Skipped {
        reason: SkipReason,
    },
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct StepReport {
    pub step: Step,
    pub outcome: StepOutcome,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct JobSummary {
    pub job_id: String,
    pub run_id: String,
    /// Forma canónica del objetivo.
    pub target: String,
    pub status: RunStatus,
    pub steps: Vec<StepReport>,
}

/// Estado global a partir del resultado de cada paso solicitado.
pub(crate) fn overall_status(steps: &[StepReport]) -> RunStatus {
    let requested: Vec<&StepOutcome> = steps
        .iter()
        .map(|s| &s.outcome)
        .filter(|o| {
            !matches!(
                o,
                StepOutcome::Skipped {
                    reason: SkipReason::NotRequested | SkipReason::NotApplicable
                }
            )
        })
        .collect();
    if requested
        .iter()
        .any(|o| matches!(o, StepOutcome::Cancelled))
    {
        return RunStatus::Cancelled;
    }
    let completed = requested
        .iter()
        .filter(|o| matches!(o, StepOutcome::Completed { .. }))
        .count();
    let clean = requested
        .iter()
        .all(|o| matches!(o, StepOutcome::Completed { warnings, .. } if warnings.is_empty()));
    if completed == 0 {
        RunStatus::Error
    } else if clean {
        RunStatus::Ok
    } else {
        RunStatus::Partial
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn step_codes_match_serde() {
        for step in [
            Step::CertificateTransparency,
            Step::VirusTotal,
            Step::AbuseCh,
            Step::AbuseIpdb,
            Step::Otx,
            Step::GreyNoise,
            Step::InternetDb,
            Step::TorExit,
        ] {
            assert_eq!(
                serde_json::to_value(step).unwrap(),
                serde_json::Value::String(step.as_str().into())
            );
        }
    }

    fn report(outcome: StepOutcome) -> StepReport {
        StepReport {
            step: Step::Dns,
            outcome,
        }
    }

    fn done(warnings: Vec<String>) -> StepOutcome {
        StepOutcome::Completed {
            source: "s".into(),
            stats: IngestStats::default(),
            warnings,
            notes: vec![],
        }
    }

    fn failed() -> StepOutcome {
        StepOutcome::Failed {
            source: "s".into(),
            code: "timeout".into(),
            message: "m".into(),
        }
    }

    #[test]
    fn status_reflects_every_step() {
        assert_eq!(overall_status(&[report(done(vec![]))]), RunStatus::Ok);
        assert_eq!(
            overall_status(&[report(done(vec!["aviso".into()]))]),
            RunStatus::Partial
        );
        assert_eq!(
            overall_status(&[report(done(vec![])), report(failed())]),
            RunStatus::Partial
        );
        assert_eq!(overall_status(&[report(failed())]), RunStatus::Error);
        assert_eq!(
            overall_status(&[report(done(vec![])), report(StepOutcome::Cancelled)]),
            RunStatus::Cancelled
        );
    }

    #[test]
    fn opsec_skips_count_as_not_completed() {
        let blocked = StepOutcome::Skipped {
            reason: SkipReason::OpsecBlocked {
                profile: OpsecProfile::Strict,
                class: SourceClass::TargetIndirect,
            },
        };
        assert_eq!(
            overall_status(&[report(done(vec![])), report(blocked)]),
            RunStatus::Partial
        );
        let not_requested = StepOutcome::Skipped {
            reason: SkipReason::NotRequested,
        };
        assert_eq!(
            overall_status(&[report(done(vec![])), report(not_requested)]),
            RunStatus::Ok
        );
    }
}
