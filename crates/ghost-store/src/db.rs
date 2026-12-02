//! Apertura de conexiones y migraciones.

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, OpenFlags};
use rusqlite_migration::{M, Migrations};

use crate::error::{Result, StoreError};

/// `application_id` de un archivo `.gh0st` ('GHST').
pub(crate) const INVESTIGATION_APP_ID: i32 = 1_195_922_260;
/// `application_id` de `catalog.db` ('GHSC').
pub(crate) const CATALOG_APP_ID: i32 = 1_195_922_243;

const INVESTIGATION_STEPS: &[M<'static>] = &[
    M::up(include_str!("../migrations/investigation/0001_init.sql")),
    M::up(include_str!(
        "../migrations/investigation/0002_provenance_details.sql"
    )),
    M::up(include_str!(
        "../migrations/investigation/0003_open_entity_kinds.sql"
    )),
    M::up(include_str!(
        "../migrations/investigation/0004_inference.sql"
    )),
    M::up(include_str!(
        "../migrations/investigation/0005_graph_views.sql"
    )),
    M::up(include_str!(
        "../migrations/investigation/0006_support_indexes.sql"
    )),
];
const CATALOG_STEPS: &[M<'static>] = &[
    M::up(include_str!("../migrations/catalog/0001_init.sql")),
    M::up(include_str!("../migrations/catalog/0002_settings.sql")),
];

/// Versión de esquema de investigación que entiende esta versión de GH0ST.
pub(crate) const INVESTIGATION_SCHEMA_VERSION: usize = INVESTIGATION_STEPS.len();

pub(crate) const INVESTIGATION_MIGRATIONS: Migrations<'static> =
    Migrations::from_slice(INVESTIGATION_STEPS);
pub(crate) const CATALOG_MIGRATIONS: Migrations<'static> = Migrations::from_slice(CATALOG_STEPS);

#[derive(Debug, Clone, Copy)]
pub(crate) enum Mode {
    Create,
    Existing,
    ReadOnly,
}

pub(crate) fn connect(path: &Path, mode: Mode) -> Result<Connection> {
    let base = OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_URI;
    let flags = match mode {
        Mode::Create => base | OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        Mode::Existing => base | OpenFlags::SQLITE_OPEN_READ_WRITE,
        Mode::ReadOnly => base | OpenFlags::SQLITE_OPEN_READ_ONLY,
    };
    let conn = Connection::open_with_flags(path, flags)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.pragma_update(None, "foreign_keys", true)?;
    if !matches!(mode, Mode::ReadOnly) {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(conn)
}

pub(crate) fn application_id(conn: &Connection) -> Result<i32> {
    Ok(conn.pragma_query_value(None, "application_id", |row| row.get(0))?)
}

/// Comprueba que la base de datos es del tipo esperado (o está vacía) y la migra.
pub(crate) fn migrate(
    conn: &mut Connection,
    migrations: &Migrations<'static>,
    expected_app_id: i32,
) -> Result<()> {
    let app_id = application_id(conn)?;
    if app_id != 0 && app_id != expected_app_id {
        return Err(StoreError::IncompatibleFile(format!(
            "application_id inesperado ({app_id:#x})"
        )));
    }
    // Algunas migraciones reconstruyen tablas referenciadas (procedimiento de SQLite para
    // cambios de esquema): las claves foráneas se desactivan durante la migración (no se puede
    // dentro de una transacción) y se verifican después.
    conn.pragma_update(None, "foreign_keys", false)?;
    let migrated = migrations.to_latest(conn);
    let violations: rusqlite::Result<i64> =
        conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| {
            r.get(0)
        });
    conn.pragma_update(None, "foreign_keys", true)?;
    migrated?;
    if violations? > 0 {
        return Err(StoreError::Corrupt(
            "la migración dejó referencias rotas entre tablas".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn migrations_are_valid() {
        assert!(INVESTIGATION_MIGRATIONS.validate().is_ok());
        assert!(CATALOG_MIGRATIONS.validate().is_ok());
    }

    /// Un archivo v2 con datos se migra a v3 sin perder entidades ni romper referencias.
    #[test]
    fn v2_files_migrate_to_open_entity_kinds() {
        let dir = tempfile::tempdir().unwrap();
        let mut conn = connect(&dir.path().join("old.ghost"), Mode::Create).unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        INVESTIGATION_MIGRATIONS.to_version(&mut conn, 2).unwrap();
        conn.pragma_update(None, "foreign_keys", true).unwrap();
        let now = "2026-01-01T00:00:00.000Z";
        conn.execute_batch(&format!(
            "INSERT INTO entity (id, kind, canonical_value, display_value, first_seen, last_seen)
             VALUES ('e1', 'domain', 'example.com', 'example.com', '{now}', '{now}'),
                    ('e2', 'ip', '192.0.2.1', '192.0.2.1', '{now}', '{now}');
             INSERT INTO relationship (id, from_id, to_id, kind, status, confidence, first_seen, last_seen)
             VALUES ('r1', 'e1', 'e2', 'resolves_to', 'observed', 0.8, '{now}', '{now}');"
        ))
        .unwrap();

        migrate(&mut conn, &INVESTIGATION_MIGRATIONS, INVESTIGATION_APP_ID).unwrap();

        let entities: i64 = conn
            .query_row("SELECT count(*) FROM entity", [], |r| r.get(0))
            .unwrap();
        assert_eq!(entities, 2);
        let fk: bool = conn
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert!(fk, "las claves foráneas vuelven a estar activas");
        // La relación sigue referenciando la tabla reconstruida.
        assert!(
            conn.execute("DELETE FROM entity WHERE id = 'e2'", [])
                .is_err()
        );
    }
}
