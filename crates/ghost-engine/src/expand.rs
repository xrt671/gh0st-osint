//! Registro de módulos por tipo de entidad.
//!
//! Dice qué módulos de recolección acepta cada tipo de entidad y los lanza sobre una entidad del
//! grafo con su configuración por defecto. La política OPSEC la aplica cada módulo como siempre:
//! la expansión no la salta ni añade pasos de contacto directo (el handshake TLS, por ejemplo,
//! queda fuera: se lanza desde Certificate Intelligence).

use ghost_core::{EntityKind, InvestigationId};
use serde::{Deserialize, Serialize};

use crate::certificate::CertificateRequest;
use crate::domain::DomainRequest;
use crate::email::EmailRequest;
use crate::ip::IpRequest;
use crate::jobs::{JobEvent, JobSummary, Step};
use crate::organization::OrganizationRequest;
use crate::threat::ThreatRequest;
use crate::{Engine, EngineError};

/// Módulo que se puede lanzar desde un nodo del mapa.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ExpansionModule {
    Domain,
    Ip,
    Certificate,
    Email,
    Organization,
    Threat,
}

/// Por qué un módulo aplicable no se puede lanzar sobre esta entidad.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum ExpansionBlock {
    /// La organización no tiene LEI registrado: hay que buscarla en Organization Intelligence.
    MissingLei,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct ExpansionOption {
    pub module: ExpansionModule,
    /// Pasos que se ejecutan (la interfaz muestra su progreso).
    pub steps: Vec<Step>,
    pub blocked: Option<ExpansionBlock>,
}

const THREAT_STEPS: [Step; 7] = [
    Step::VirusTotal,
    Step::AbuseCh,
    Step::AbuseIpdb,
    Step::Otx,
    Step::GreyNoise,
    Step::InternetDb,
    Step::TorExit,
];

/// Módulos que aceptan cada tipo de entidad, en el orden en que se ofrecen.
pub fn modules_for(kind: EntityKind) -> &'static [ExpansionModule] {
    use ExpansionModule as M;
    match kind {
        EntityKind::Domain => &[M::Domain, M::Certificate, M::Email, M::Threat],
        EntityKind::Ip => &[M::Ip, M::Threat],
        EntityKind::Email => &[M::Email],
        EntityKind::Organization => &[M::Organization],
        // Hash SHA-256 (documento) o MD5/SHA-1 (indicador).
        EntityKind::Document | EntityKind::Indicator => &[M::Threat],
        _ => &[],
    }
}

fn steps(module: ExpansionModule, kind: EntityKind) -> Vec<Step> {
    match module {
        ExpansionModule::Domain => {
            vec![Step::Dns, Step::Registration, Step::CertificateTransparency]
        }
        ExpansionModule::Ip => vec![
            Step::Registration,
            Step::Asn,
            Step::ReverseDns,
            Step::Geolocation,
        ],
        ExpansionModule::Certificate => vec![Step::CertificateTransparency],
        ExpansionModule::Email if kind == EntityKind::Email => {
            vec![
                Step::EmailAddress,
                Step::MailDns,
                Step::Dkim,
                Step::Breaches,
            ]
        }
        ExpansionModule::Email => vec![Step::MailDns, Step::Dkim],
        ExpansionModule::Organization => vec![Step::Lei, Step::Wikidata],
        ExpansionModule::Threat => THREAT_STEPS.to_vec(),
    }
}

impl Engine {
    /// Módulos que se pueden lanzar sobre una entidad del grafo.
    pub fn expansion_options(
        &self,
        investigation: InvestigationId,
        entity_id: &str,
    ) -> Result<Vec<ExpansionOption>, EngineError> {
        let target = self.workspace.expansion_target(investigation, entity_id)?;
        let Some(kind) = EntityKind::parse(&target.kind) else {
            return Ok(Vec::new());
        };
        Ok(modules_for(kind)
            .iter()
            .map(|&module| ExpansionOption {
                module,
                steps: steps(module, kind),
                blocked: (module == ExpansionModule::Organization && target.lei.is_none())
                    .then_some(ExpansionBlock::MissingLei),
            })
            .collect())
    }

    /// Lanza un módulo sobre una entidad del grafo con su configuración por defecto. Lo que
    /// encuentre se añade al grafo sin duplicar (las entidades se deduplican por clave).
    pub async fn expand(
        &self,
        investigation: InvestigationId,
        entity_id: &str,
        module: ExpansionModule,
        emit: impl Fn(JobEvent) + Send + Sync + 'static,
    ) -> Result<JobSummary, EngineError> {
        let target = self.workspace.expansion_target(investigation, entity_id)?;
        let kind = EntityKind::parse(&target.kind).ok_or(EngineError::NotExpandable)?;
        if !modules_for(kind).contains(&module) {
            return Err(EngineError::NotExpandable);
        }
        let input = target.canonical.as_str();
        match module {
            ExpansionModule::Domain => {
                let request = DomainRequest {
                    dns: true,
                    registration: true,
                    certificate_transparency: true,
                };
                self.run_domain(investigation, input, request, emit).await
            }
            ExpansionModule::Ip => {
                let request = IpRequest {
                    registration: true,
                    asn: true,
                    reverse_dns: true,
                    geolocation: true,
                };
                self.run_ip(investigation, input, request, emit).await
            }
            ExpansionModule::Certificate => {
                let request = CertificateRequest {
                    certificate_transparency: true,
                    include_subdomains: false,
                    tls: false,
                    port: 443,
                };
                self.run_certificate(investigation, input, request, emit)
                    .await
            }
            ExpansionModule::Email => {
                let request = EmailRequest {
                    mail_dns: true,
                    dkim: true,
                    breaches: kind == EntityKind::Email,
                };
                self.run_email(investigation, input, request, emit).await
            }
            ExpansionModule::Organization => {
                let lei = target.lei.as_deref().ok_or(EngineError::NotExpandable)?;
                let request = OrganizationRequest {
                    gleif: true,
                    wikidata: true,
                };
                self.run_organization(investigation, lei, &target.display, request, emit)
                    .await
            }
            ExpansionModule::Threat => {
                let request = ThreatRequest {
                    virustotal: true,
                    abusech: true,
                    abuseipdb: true,
                    otx: true,
                    greynoise: true,
                    internetdb: true,
                    tor: true,
                    // Las fuentes personalizadas se eligen a mano en Threat Intelligence.
                    custom: Vec::new(),
                };
                self.run_threat(investigation, input, request, emit).await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_offers_modules_by_kind() {
        assert_eq!(
            modules_for(EntityKind::Domain),
            [
                ExpansionModule::Domain,
                ExpansionModule::Certificate,
                ExpansionModule::Email,
                ExpansionModule::Threat
            ]
        );
        assert_eq!(modules_for(EntityKind::Document), [ExpansionModule::Threat]);
        assert!(modules_for(EntityKind::Asn).is_empty());
        assert!(modules_for(EntityKind::Malware).is_empty());
    }

    #[test]
    fn email_steps_depend_on_the_target() {
        assert_eq!(
            steps(ExpansionModule::Email, EntityKind::Domain),
            [Step::MailDns, Step::Dkim]
        );
        assert!(steps(ExpansionModule::Email, EntityKind::Email).contains(&Step::Breaches));
    }

    #[test]
    fn expansion_never_adds_direct_contact() {
        for kind in [EntityKind::Domain, EntityKind::Ip, EntityKind::Email] {
            for &module in modules_for(kind) {
                assert!(!steps(module, kind).contains(&Step::Tls));
            }
        }
    }
}
