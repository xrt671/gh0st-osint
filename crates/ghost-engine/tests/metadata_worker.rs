//! Análisis de metadatos en un subproceso aislado.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Arc;

use ghost_core::{NewInvestigation, OpsecProfile};
use ghost_engine::{Engine, METADATA_WORKER_ARG};
use ghost_store::{RunStatus, Workspace};

fn worker() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_ghost-metadata-worker"))
}

#[tokio::test]
async fn files_are_analyzed_in_an_isolated_process() {
    let dir = tempfile::tempdir().unwrap();
    let ws = Arc::new(Workspace::open(dir.path(), "test").unwrap());
    let id = ws
        .create(&NewInvestigation {
            name: "Docs".into(),
            objective: "Test".into(),
            description: String::new(),
            opsec_profile: OpsecProfile::Strict,
        })
        .unwrap()
        .id;
    let engine = Engine::new(ws, "GH0ST-test")
        .unwrap()
        .with_metadata_worker(worker());

    let pdf = dir.path().join("nota.pdf");
    std::fs::write(
        &pdf,
        b"%PDF-1.7\n2 0 obj\n<< /Author (Ana) /Producer (Microsoft Word) >>\nendobj\n\
          trailer\n<< /Info 2 0 R >>\n%%EOF\n",
    )
    .unwrap();
    // Un archivo hostil (cabecera de ZIP con datos basura) no tumba nada.
    let hostile = dir.path().join("raro.docx");
    let mut junk = b"PK\x03\x04".to_vec();
    junk.extend(std::iter::repeat_n(0xFFu8, 4096));
    std::fs::write(&hostile, junk).unwrap();

    let results = engine
        .analyze_files(id, vec![pdf, hostile], |_| {})
        .await
        .unwrap();
    assert_eq!(results[0].status, Some(RunStatus::Ok));
    assert_eq!(results[1].status, Some(RunStatus::Ok), "{:?}", results[1]);

    let sha = results[0].sha256.clone().unwrap();
    let view = engine.workspace().metadata_view(id, &sha).unwrap();
    assert!(
        view.metadata
            .iter()
            .any(|f| f.predicate == "metadata.author" && f.value == "Ana")
    );
}

#[test]
fn the_worker_rejects_malformed_input_without_output() {
    let mut child = Command::new(worker())
        .arg(METADATA_WORKER_ARG)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"esto no es json\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
}
