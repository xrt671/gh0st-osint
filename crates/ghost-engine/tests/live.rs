//! Prueba contra las fuentes reales. No se ejecuta en CI (`#[ignore]`): depende de la red y de
//! servicios de terceros. Ejecutar a mano con:
//!
//! ```sh
//! cargo test -p ghost-engine --test live -- --ignored --nocapture
//! ```

// Archivo solo de pruebas: los auxiliares compartidos también fallan con `unwrap`, como los
// propios tests (clippy.toml solo lo permite dentro de funciones `#[test]`).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use ghost_core::{NewInvestigation, OpsecProfile};
use ghost_engine::{
    CertificateRequest, DomainRequest, EmailRequest, Engine, IpRequest, OrganizationRequest, Step,
    StepOutcome, ThreatRequest,
};
use ghost_store::Workspace;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn example_com_against_real_sources() {
    let dir = tempfile::tempdir().unwrap();
    let ws = Arc::new(Workspace::open(dir.path(), "live-test").unwrap());
    let id = ws
        .create(&NewInvestigation {
            name: "Live".into(),
            objective: "Prueba de integración".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Standard,
        })
        .unwrap()
        .id;
    let engine = Engine::new(Arc::clone(&ws), "GH0ST/0.1 (OSINT research tool)").unwrap();
    let request = DomainRequest {
        dns: true,
        registration: true,
        certificate_transparency: true,
    };

    let summary = engine
        .run_domain(id, "example.com", request, |event| println!("{event:?}"))
        .await
        .unwrap();
    println!("\nESTADO: {:?}", summary.status);
    for step in &summary.steps {
        println!("{:?}: {:?}", step.step, step.outcome);
    }

    let view = ws.domain_view(id, "example.com").unwrap();
    println!("\nDNS ({}):", view.dns.len());
    for fact in &view.dns {
        println!(
            "  {} {} [{:?} {:?}] {:?}",
            fact.predicate, fact.value, fact.status, fact.confidence, fact.sources
        );
    }
    println!("REGISTRO ({}):", view.registration.len());
    for fact in &view.registration {
        println!(
            "  {} {} [{:?}] {:?}",
            fact.predicate, fact.value, fact.status, fact.sources
        );
    }
    println!("SUBDOMINIOS: {}", view.subdomains.len());
    for fact in view.subdomains.iter().take(10) {
        println!("  {} {:?}", fact.value, fact.sources);
    }

    // DNS no debería fallar contra example.com.
    assert!(matches!(
        summary.steps[0].outcome,
        StepOutcome::Completed { .. }
    ));
    assert!(view.dns.iter().any(|f| f.predicate == "dns.ns"));
}

fn print_ip_view(ws: &Workspace, id: ghost_core::InvestigationId, ip: &str) {
    let view = ws.ip_view(id, ip).unwrap();
    println!("\nIP {ip} ({})", view.scope);
    for block in &view.netblocks {
        println!(
            "  BLOQUE {} {} [{:?} {:?}] {:?}",
            block.link.predicate,
            block.link.value,
            block.link.status,
            block.link.confidence,
            block.link.sources
        );
        for d in &block.details {
            println!("    {} = {} {:?}", d.predicate, d.value, d.sources);
        }
    }
    for asn in &view.asns {
        println!(
            "  AS {} [{:?}] {:?}",
            asn.link.value, asn.link.status, asn.link.sources
        );
        for d in &asn.details {
            println!("    {} = {} {:?}", d.predicate, d.value, d.sources);
        }
    }
    for f in &view.reverse_dns {
        println!("  PTR {} {} {:?}", f.value, f.qualifiers, f.status);
    }
    for f in &view.geolocation {
        println!("  GEO {} = {}", f.predicate, f.value);
    }
    for f in &view.domains {
        println!("  DOMINIO {} {:?}", f.value, f.status);
    }
}

async fn live_engine() -> (
    tempfile::TempDir,
    Arc<Workspace>,
    Engine,
    ghost_core::InvestigationId,
) {
    let dir = tempfile::tempdir().unwrap();
    let ws = Arc::new(Workspace::open(dir.path(), "live-test").unwrap());
    let id = ws
        .create(&NewInvestigation {
            name: "Live IP".into(),
            objective: "Prueba de integración".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Standard,
        })
        .unwrap()
        .id;
    let engine = Engine::new(Arc::clone(&ws), "GH0ST/0.1 (OSINT research tool)").unwrap();
    (dir, ws, engine, id)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn public_resolvers_against_real_sources() {
    let (_dir, ws, engine, id) = live_engine().await;
    let request = IpRequest {
        registration: true,
        asn: true,
        reverse_dns: true,
        geolocation: false,
    };
    for ip in [
        "8.8.8.8",
        "1.1.1.1",
        "2a00:1450:4001:80b::200e",
        "193.0.6.139",
    ] {
        let summary = engine.run_ip(id, ip, request, |_| {}).await.unwrap();
        println!("\n== {ip}: {:?}", summary.status);
        for step in &summary.steps {
            println!("{:?}: {:?}", step.step, step.outcome);
        }
        print_ip_view(&ws, id, &summary.target);
        assert!(matches!(
            summary.steps[0].outcome,
            StepOutcome::Completed { .. }
        ));
        assert!(matches!(
            summary.steps[1].outcome,
            StepOutcome::Completed { .. }
        ));
    }
}

/// Descarga real de DB-IP City Lite (~60 MB) y consulta local.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red; descarga grande"]
async fn geo_database_download_and_lookup() {
    let (_dir, ws, engine, id) = live_engine().await;
    let status = engine.download_geo_database().await.unwrap();
    println!("{status:?}");
    assert!(status.installed);
    let request = IpRequest {
        registration: false,
        asn: false,
        reverse_dns: false,
        geolocation: true,
    };
    let summary = engine.run_ip(id, "8.8.8.8", request, |_| {}).await.unwrap();
    println!("{:?}", summary.steps[3].outcome);
    print_ip_view(&ws, id, "8.8.8.8");
    assert!(!ws.ip_view(id, "8.8.8.8").unwrap().geolocation.is_empty());
}

/// La alternativa de ASN (RIPEstat) contra el servicio real.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn ripestat_fallback_against_real_service() {
    let net = ghost_net::Net::new(&Default::default(), "GH0ST/0.1 (OSINT research tool)").unwrap();
    let cancel = ghost_net::CancellationToken::new();
    let outcome = ghost_sources::asn::collect_ripestat(&net, "8.8.8.8".parse().unwrap(), &cancel)
        .await
        .unwrap();
    for o in &outcome.observations {
        println!(
            "{} {} {:?}",
            o.subject.canonical(),
            o.predicate.as_str(),
            o.object
        );
    }
    assert!(
        outcome
            .observations
            .iter()
            .any(|o| o.predicate.as_str() == "bgp.origin")
    );
}

/// Certificate Intelligence completo (CT + handshake TLS) con perfil activo. Para probar la
/// alternativa sin CertSpotter: `GHOST_LIVE_DOMAIN=otro.dominio`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn certificates_against_real_sources() {
    let domain = std::env::var("GHOST_LIVE_DOMAIN").unwrap_or_else(|_| "example.com".into());
    let dir = tempfile::tempdir().unwrap();
    let ws = Arc::new(Workspace::open(dir.path(), "live-test").unwrap());
    let id = ws
        .create(&NewInvestigation {
            name: "Live certs".into(),
            objective: "Prueba de integración".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Active,
        })
        .unwrap()
        .id;
    let engine = Engine::new(Arc::clone(&ws), "GH0ST/0.1 (OSINT research tool)").unwrap();
    let request = CertificateRequest {
        certificate_transparency: true,
        include_subdomains: false,
        tls: true,
        port: 443,
    };
    let summary = engine
        .run_certificate(id, &domain, request, |event| println!("{event:?}"))
        .await
        .unwrap();
    println!(
        "
ESTADO: {:?}",
        summary.status
    );
    for step in &summary.steps {
        println!("{:?}: {:?}", step.step, step.outcome);
    }
    let view = ws.certificate_view(id, &domain).unwrap();
    println!(
        "
CERTIFICADOS ({}):",
        view.certificates.len()
    );
    for cert in view.certificates.iter().take(15) {
        println!(
            "  {} | {:?} | {:?} → {:?} | {:?} | servido={} ct={} | {} nombres",
            cert.label,
            cert.issuer_org,
            cert.not_before,
            cert.not_after,
            cert.validation,
            cert.served,
            cert.in_ct,
            cert.names.len()
        );
    }
    println!(
        "RELACIONADOS: {:?}",
        view.related_domains
            .iter()
            .map(|d| &d.value)
            .collect::<Vec<_>>()
    );
    println!(
        "TLS: {:?}",
        view.tls
            .facts
            .iter()
            .map(|f| (&f.predicate, &f.value))
            .collect::<Vec<_>>()
    );
    for cert in &view.tls.chain {
        println!(
            "  cadena: {} ({:?}) ct={}",
            cert.label, cert.kind, cert.in_ct
        );
    }

    let tls = summary.steps.iter().find(|s| s.step == Step::Tls).unwrap();
    assert!(
        matches!(tls.outcome, StepOutcome::Completed { .. }),
        "{:?}",
        tls.outcome
    );
    assert!(!view.tls.chain.is_empty());
    assert!(view.certificates.iter().any(|c| c.served));
}

/// Alternativa del inventario: crt.sh con descarga de los DER más recientes.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn crtsh_certificate_fallback() {
    let net = ghost_net::Net::new(&Default::default(), "GH0ST/0.1 (OSINT research tool)").unwrap();
    let domain = ghost_core::EntityRef::domain("example.com").unwrap();
    let outcome = ghost_sources::certs::collect_crtsh(
        &net,
        &domain,
        false,
        &ghost_net::CancellationToken::new(),
    )
    .await
    .unwrap();
    println!(
        "artefactos={} observaciones={} avisos={:?} notas={:?}",
        outcome.artifacts.len(),
        outcome.observations.len(),
        outcome.warnings,
        outcome.notes
    );
    assert!(outcome.artifacts.len() > 1);
    assert!(!outcome.observations.is_empty());
}

/// Email Intelligence sobre un dominio real (postura de correo y DKIM) y Pwned Passwords.
/// Las filtraciones no se prueban aquí: requieren una clave de HIBP de pago.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn email_posture_and_pwned_passwords_against_real_sources() {
    let domain = std::env::var("GHOST_LIVE_MAIL_DOMAIN").unwrap_or_else(|_| "github.com".into());
    let dir = tempfile::tempdir().unwrap();
    let ws = Arc::new(Workspace::open(dir.path(), "live-test").unwrap());
    let id = ws
        .create(&NewInvestigation {
            name: "Live mail".into(),
            objective: "Prueba de integración".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Standard,
        })
        .unwrap()
        .id;
    let engine = Engine::new(Arc::clone(&ws), "GH0ST/0.1 (OSINT research tool)")
        .unwrap()
        .with_secret_store(Arc::new(ghost_secrets::MemoryStore::default()));
    let request = EmailRequest {
        mail_dns: true,
        dkim: true,
        breaches: true,
    };
    let address = format!("security@{domain}");
    let summary = engine
        .run_email(id, &address, request, |_| {})
        .await
        .unwrap();
    println!("ESTADO: {:?}", summary.status);
    for step in &summary.steps {
        println!("{:?}: {:?}", step.step, step.outcome);
    }
    let view = ws.email_view(id, &address).unwrap();
    println!(
        "DIRECCIÓN: {:?}",
        view.address
            .iter()
            .map(|f| (&f.predicate, &f.value))
            .collect::<Vec<_>>()
    );
    println!(
        "MX: {:?}",
        view.mx.iter().map(|f| &f.value).collect::<Vec<_>>()
    );
    for fact in &view.mail {
        println!(
            "  {} = {} {}",
            fact.predicate,
            ghost_live_excerpt(&fact.value),
            fact.qualifiers
        );
    }
    assert!(view.mail.iter().any(|f| f.predicate == "mail.spf"));
    assert!(view.mail.iter().any(|f| f.predicate == "mail.dmarc"));

    let weak = engine
        .check_pwned_password("password".into())
        .await
        .unwrap();
    println!("«password» aparece {} veces", weak.count);
    assert!(weak.count > 1_000_000);
    let random = engine
        .check_pwned_password("Gh0st-Live-Test-8f1c2e7a9d4b6".into())
        .await
        .unwrap();
    assert_eq!(random.count, 0);
}

fn ghost_live_excerpt(value: &str) -> String {
    value.chars().take(90).collect()
}

/// Llavero real del sistema: guarda y borra una clave de prueba solo si no hay ninguna.
#[test]
#[ignore = "usa el llavero del sistema"]
fn keyring_round_trip() {
    use ghost_secrets::{KeyringStore, SecretKey, SecretStore};
    let store = KeyringStore;
    if store.is_set(SecretKey::HibpApiKey).unwrap() {
        println!("ya hay una clave configurada: no se toca");
        return;
    }
    store.set(SecretKey::HibpApiKey, "gh0st-test-key").unwrap();
    assert_eq!(
        store.get(SecretKey::HibpApiKey).unwrap().as_deref(),
        Some("gh0st-test-key")
    );
    store.delete(SecretKey::HibpApiKey).unwrap();
    assert!(!store.is_set(SecretKey::HibpApiKey).unwrap());
    println!("llavero OK");
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn organization_against_gleif_and_wikidata() {
    let (_dir, ws, engine, id) = live_engine().await;
    let candidates = engine.search_organizations("Telefonica").await.unwrap();
    println!("CANDIDATOS: {}", candidates.len());
    for c in candidates.iter().take(5) {
        println!("  {} {} {:?}", c.lei, c.legal_name, c.country);
    }
    assert!(!candidates.is_empty());
    let by_lei = engine
        .search_organizations("549300EEJH4FEPDBBR25")
        .await
        .unwrap();
    assert_eq!(by_lei.len(), 1);

    let request = OrganizationRequest {
        gleif: true,
        wikidata: true,
    };
    let summary = engine
        .run_organization(
            id,
            "549300EEJH4FEPDBBR25",
            &by_lei[0].legal_name,
            request,
            |_| {},
        )
        .await
        .unwrap();
    for step in &summary.steps {
        println!("{:?}: {:?}", step.step, step.outcome);
    }
    assert!(
        summary
            .steps
            .iter()
            .all(|s| matches!(s.outcome, StepOutcome::Completed { .. }))
    );

    let entity = ws
        .organization_by_lei(id, "549300EEJH4FEPDBBR25")
        .unwrap()
        .unwrap();
    let view = ws.organization_view(id, &entity).unwrap();
    println!("\nORGANIZACIÓN: {}", view.organization.value);
    for fact in &view.facts {
        println!("  {} {} {:?}", fact.predicate, fact.value, fact.sources);
    }
    println!("FILIALES: {}", view.subsidiaries.len());
    for fact in view.subsidiaries.iter().take(10) {
        println!("  {} {:?}", fact.value, fact.sources);
    }
    assert!(
        view.facts
            .iter()
            .any(|f| f.predicate == "org.website" && f.value == "telefonica.com")
    );
    assert!(view.subsidiaries.len() > 5);
    let list = ws.organizations(id).unwrap();
    assert!(
        list.iter()
            .any(|o| o.lei.as_deref() == Some("549300EEJH4FEPDBBR25") && o.last_run_at.is_some())
    );
}

/// Fuentes sin clave (OTX, GreyNoise, InternetDB, Tor) con indicadores públicos conocidos. Las
/// fuentes con clave se omiten si no hay clave en el llavero.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn threat_against_free_sources() {
    let (_dir, ws, engine, id) = live_engine().await;
    let all = ThreatRequest {
        virustotal: true,
        abusech: true,
        abuseipdb: true,
        otx: true,
        greynoise: true,
        internetdb: true,
        tor: true,
        custom: Vec::new(),
    };
    for indicator in [
        "8.8.8.8",
        "example.com",
        // EICAR (archivo de prueba antivirus): MD5.
        "44d88612fea8a8f36de82e1278abb02f",
    ] {
        let summary = engine
            .run_threat(id, indicator, all.clone(), |_| {})
            .await
            .unwrap();
        println!(
            "
== {indicator}: {:?}",
            summary.status
        );
        for step in &summary.steps {
            println!("  {:?}: {:?}", step.step, step.outcome);
        }
        assert!(
            summary
                .steps
                .iter()
                .any(|s| s.step == Step::Otx && matches!(s.outcome, StepOutcome::Completed { .. }))
        );
    }
    let list = ws.threat_targets(id).unwrap();
    for item in &list {
        println!("{} {} {:?}", item.kind, item.value, item.verdicts);
        let view = ws.threat_view(id, &item.entity_id).unwrap();
        for fact in view.facts.iter().take(40) {
            println!("    {} = {} {:?}", fact.predicate, fact.value, fact.sources);
        }
    }
    let google = list.iter().find(|i| i.canonical == "8.8.8.8").unwrap();
    assert!(!google.verdicts.is_empty());
    let view = ws.threat_view(id, &google.entity_id).unwrap();
    assert!(
        view.facts
            .iter()
            .any(|f| f.predicate == "threat.shodan.port")
    );
    assert!(
        view.facts
            .iter()
            .any(|f| f.predicate == "threat.tor.exit_node" && f.value == "false")
    );
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requiere red y servicios externos"]
async fn custom_source_against_a_public_api() {
    use ghost_core::custom_source::{CustomAuth, CustomField, CustomSource, IndicatorKind};
    use ghost_core::provenance::Reliability;

    let (_dir, ws, engine, id) = live_engine().await;
    // Almacén en memoria: la prueba no toca el llavero real.
    let engine = engine.with_secret_store(Arc::new(ghost_secrets::MemoryStore::default()));
    let source = engine
        .save_custom_source(CustomSource {
            id: None,
            name: "InternetDB (personalizada)".into(),
            url_template: "https://internetdb.shodan.io/{indicator}".into(),
            kinds: vec![IndicatorKind::Ip],
            auth: CustomAuth::None,
            reliability: Reliability::B,
            fields: vec![
                CustomField {
                    label: "puertos".into(),
                    pointer: "/ports".into(),
                },
                CustomField {
                    label: "nombres".into(),
                    pointer: "/hostnames".into(),
                },
            ],
        })
        .unwrap();
    let request = ThreatRequest {
        virustotal: false,
        abusech: false,
        abuseipdb: false,
        otx: false,
        greynoise: false,
        internetdb: false,
        tor: false,
        custom: vec![source.id.unwrap()],
    };
    let summary = engine
        .run_threat(id, "8.8.8.8", request, |_| {})
        .await
        .unwrap();
    println!("{summary:#?}");
    assert_eq!(summary.status.as_str(), "ok");
    let target = ws
        .threat_targets(id)
        .unwrap()
        .into_iter()
        .find(|t| t.canonical == "8.8.8.8")
        .unwrap();
    let view = ws.threat_view(id, &target.entity_id).unwrap();
    let facts: Vec<_> = view
        .facts
        .iter()
        .filter(|f| f.predicate.starts_with("threat.custom."))
        .map(|f| (f.predicate.clone(), f.value.clone()))
        .collect();
    println!("{facts:#?}");
    assert!(facts.iter().any(|(_, v)| v.starts_with("puertos: ")));
}
