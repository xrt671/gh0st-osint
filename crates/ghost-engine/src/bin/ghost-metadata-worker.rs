//! Worker de metadatos independiente (pruebas). La aplicación usa su propio ejecutable con el
//! argumento `--gh0st-metadata-worker`.

fn main() {
    std::process::exit(ghost_engine::metadata_worker_main());
}
