//! Rendimiento con una investigación grande.
//!
//! `cargo test -p ghost-store --release --test perf -- --ignored --nocapture`
//!
//! Genera una investigación sintética (miles de dominios, IP, certificados y organizaciones) y
//! mide las operaciones que hace la interfaz. Los umbrales son holgados: detectan regresiones
//! de orden de magnitud (una consulta sin índice), no variaciones finas.

use std::time::{Duration, Instant};

use ghost_core::provenance::{
    ArtifactDraft, Credibility, ObservationDraft, ObservationObject, Predicate, Reliability,
    SourceInfo, SourceOutcome,
};
use ghost_core::{EntityRef, NewInvestigation, OpsecProfile, SourceClass};
use ghost_store::report_data::ReportOptions;
use ghost_store::{RunStatus, Workspace};
use serde_json::json;

const DOMAINS: usize = 6_000;

const SOURCE: SourceInfo = SourceInfo {
    id: "synthetic",
    name: "Sintética",
    class: SourceClass::ThirdPartyPassive,
    reliability: Reliability::B,
    independence_group: "synthetic",
    url: "",
};

fn obs(subject: EntityRef, predicate: Predicate, object: ObservationObject) -> ObservationDraft {
    ObservationDraft {
        subject,
        predicate,
        object,
        observed_at: "2026-12-01T10:00:00.000Z".into(),
        method: "perf",
        credibility: Credibility::PROBABLE,
        transformations: vec![],
        qualifiers: json!({}),
        artifact: Some(0),
    }
}

fn timed<T>(label: &str, limit: Duration, f: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let out = f();
    let elapsed = start.elapsed();
    println!("{label:<40} {elapsed:>10.1?}");
    assert!(elapsed < limit, "{label}: {elapsed:?} (límite {limit:?})");
    out
}

#[test]
#[ignore = "prueba de rendimiento: ejecutar en release"]
fn large_investigation_stays_responsive() {
    let dir = tempfile::tempdir().unwrap();
    let ws = Workspace::open(dir.path(), "perf").unwrap();
    let id = ws
        .create(&NewInvestigation {
            name: "Grande".into(),
            objective: "Rendimiento".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Standard,
        })
        .unwrap()
        .id;

    let root = EntityRef::domain("example.com").unwrap();
    let a = Predicate::new("dns.a", Some("resolves_to"));
    let san = Predicate::new("cert.san", Some("covers"));
    let subject = Predicate::new("cert.subject_org", Some("issued_to"));
    let txt = Predicate::new("dns.txt", None);
    let sub = Predicate::new("ct.subdomain_of", Some("subdomain_of"));
    let website = Predicate::new("org.website", Some("official_website"));

    let mut observations = Vec::new();
    for i in 0..DOMAINS {
        let domain = EntityRef::domain(&format!("host{i}.example.com")).unwrap();
        let ip = EntityRef::ip(&format!(
            "10.{}.{}.{}",
            i / 65_536,
            (i / 256) % 256,
            i % 256
        ))
        .unwrap_or_else(|_| EntityRef::ip("192.0.2.1").unwrap());
        let ip = if ip.canonical().starts_with("10.") {
            EntityRef::ip(&format!(
                "198.{}.{}.{}",
                18 + (i / 65_536),
                (i / 256) % 256,
                i % 256
            ))
            .unwrap()
        } else {
            ip
        };
        let cert = EntityRef::certificate(&format!("{:064x}", i + 1), None).unwrap();
        let org = EntityRef::organization(&format!("Empresa {} S.A.", i % 500)).unwrap();
        observations.push(obs(domain.clone(), a, ObservationObject::Entity(ip)));
        observations.push(obs(
            domain.clone(),
            sub,
            ObservationObject::Entity(root.clone()),
        ));
        observations.push(obs(
            domain.clone(),
            txt,
            ObservationObject::Literal(format!("v=spf1 include:_spf{i}.example -all")),
        ));
        observations.push(obs(
            cert.clone(),
            san,
            ObservationObject::Entity(domain.clone()),
        ));
        observations.push(obs(cert, subject, ObservationObject::Entity(org.clone())));
        if i < 500 {
            let web = EntityRef::domain(&format!("empresa{i}.example")).unwrap();
            observations.push(obs(org, website, ObservationObject::Entity(web)));
        }
    }
    let total = observations.len();

    let run = ws.begin_run(id, "domain", &root, &json!({})).unwrap();
    timed(
        &format!("ingesta ({total} observaciones)"),
        Duration::from_secs(60),
        || {
            ws.ingest(
                id,
                run,
                &SourceOutcome {
                    source: SOURCE,
                    artifacts: vec![ArtifactDraft {
                        fetched_at: "2026-12-01T10:00:00.000Z".into(),
                        request_summary: "sintética".into(),
                        media_type: "application/json".into(),
                        body: b"{}".to_vec(),
                    }],
                    observations,
                    warnings: vec![],
                    notes: vec![],
                },
            )
            .unwrap()
        },
    );
    timed("cierre + inferencia", Duration::from_secs(20), || {
        ws.finish_run(id, run, RunStatus::Ok, &json!({})).unwrap();
    });

    let graph = timed("grafo (5000 aristas)", Duration::from_secs(3), || {
        ws.graph(id, 5_000).unwrap()
    });
    assert!(graph.truncated);
    timed("vista de dominio (raíz)", Duration::from_secs(2), || {
        ws.domain_view(id, "example.com").unwrap()
    });
    timed("vista de dominio (hoja)", Duration::from_secs(1), || {
        ws.domain_view(id, "host42.example.com").unwrap()
    });
    let node = graph
        .nodes
        .iter()
        .find(|n| n.label == "example.com")
        .unwrap();
    timed("procedencia de la raíz", Duration::from_secs(2), || {
        ws.entity_provenance(id, &node.id).unwrap()
    });
    timed("resumen de inferencias", Duration::from_secs(2), || {
        ws.inference_overview(id).unwrap()
    });
    timed("recalcular inferencias", Duration::from_secs(20), || {
        ws.run_inference(id).unwrap()
    });
    let data = timed("datos del informe", Duration::from_secs(5), || {
        ws.report_data(id, &ReportOptions::default()).unwrap()
    });
    assert!(!data.relationships.is_empty());
    timed("verificar historial", Duration::from_secs(2), || {
        ws.verify_activity(id).unwrap()
    });
}
