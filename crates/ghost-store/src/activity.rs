//! Historial de actividad encadenado por hash.
//!
//! `hash = SHA-256(prev_hash ␟ seq ␟ ts ␟ actor ␟ action ␟ target_kind ␟ target_id ␟ details)`.
//! Modificar, borrar o reordenar una entrada rompe la cadena a partir de ese punto. Los
//! triggers SQL impiden `UPDATE`/`DELETE`; la cadena detecta cambios hechos fuera de GH0ST.

use ghost_core::ActivityAction;
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::error::Result;
use crate::model::{ActivityEntry, ChainBreak, ChainStatus};

pub(crate) const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

const SEPARATOR: u8 = 0x1F;
const NONE_MARKER: &[u8] = b"\x00";

#[derive(Debug, Clone, Copy)]
pub(crate) enum Actor {
    Analyst,
    System,
}

impl Actor {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Analyst => "analyst",
            Self::System => "system",
        }
    }
}

#[derive(Debug)]
pub(crate) struct NewActivity<'a> {
    pub actor: Actor,
    pub action: ActivityAction,
    pub target_kind: Option<&'a str>,
    pub target_id: Option<&'a str>,
    pub details: serde_json::Value,
}

struct HashInput<'a> {
    prev_hash: &'a str,
    seq: i64,
    ts: &'a str,
    actor: &'a str,
    action: &'a str,
    target_kind: Option<&'a str>,
    target_id: Option<&'a str>,
    details: &'a str,
}

fn compute_hash(input: &HashInput<'_>) -> String {
    let mut hasher = Sha256::new();
    let seq = input.seq.to_string();
    let fields: [Option<&str>; 8] = [
        Some(input.prev_hash),
        Some(&seq),
        Some(input.ts),
        Some(input.actor),
        Some(input.action),
        input.target_kind,
        input.target_id,
        Some(input.details),
    ];
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            hasher.update([SEPARATOR]);
        }
        match field {
            Some(value) => hasher.update(value.as_bytes()),
            None => hasher.update(NONE_MARKER),
        }
    }
    hex::encode(hasher.finalize())
}

/// Añade una entrada. Debe llamarse dentro de la misma transacción que la operación auditada.
pub(crate) fn append(conn: &Connection, ts: &str, entry: &NewActivity<'_>) -> Result<()> {
    let last: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, hash FROM activity_log ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (prev_seq, prev_hash) = last.unwrap_or((0, GENESIS_HASH.to_owned()));
    let seq = prev_seq + 1;
    let details = entry.details.to_string();
    let actor = entry.actor.as_str();
    let action = entry.action.as_str();

    let hash = compute_hash(&HashInput {
        prev_hash: &prev_hash,
        seq,
        ts,
        actor,
        action,
        target_kind: entry.target_kind,
        target_id: entry.target_id,
        details: &details,
    });

    conn.execute(
        "INSERT INTO activity_log
            (seq, ts, actor, action, target_kind, target_id, details, prev_hash, hash)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            seq,
            ts,
            actor,
            action,
            entry.target_kind,
            entry.target_id,
            details,
            prev_hash,
            hash
        ],
    )?;
    Ok(())
}

struct Row {
    seq: i64,
    ts: String,
    actor: String,
    action: String,
    target_kind: Option<String>,
    target_id: Option<String>,
    details: String,
    prev_hash: String,
    hash: String,
}

const SELECT_ROW: &str = "SELECT seq, ts, actor, action, target_kind, target_id, details, \
                          prev_hash, hash FROM activity_log";

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Row> {
    Ok(Row {
        seq: r.get(0)?,
        ts: r.get(1)?,
        actor: r.get(2)?,
        action: r.get(3)?,
        target_kind: r.get(4)?,
        target_id: r.get(5)?,
        details: r.get(6)?,
        prev_hash: r.get(7)?,
        hash: r.get(8)?,
    })
}

fn to_u32(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// Entradas más recientes primero. `before` pagina por número de secuencia.
pub(crate) fn list(
    conn: &Connection,
    before: Option<u32>,
    limit: u32,
) -> Result<Vec<ActivityEntry>> {
    let mut stmt = conn.prepare(&format!(
        "{SELECT_ROW} WHERE seq < ?1 ORDER BY seq DESC LIMIT ?2"
    ))?;
    let before = before.map_or(i64::MAX, i64::from);
    let rows = stmt.query_map(params![before, limit], read_row)?;
    let mut entries = Vec::new();
    for row in rows {
        let row = row?;
        entries.push(ActivityEntry {
            seq: to_u32(row.seq),
            ts: row.ts,
            actor: row.actor,
            action: row.action,
            target_kind: row.target_kind,
            target_id: row.target_id,
            details: row.details,
            hash: row.hash,
        });
    }
    Ok(entries)
}

/// Recorre la cadena completa y devuelve el primer punto de rotura, si lo hay.
pub(crate) fn verify(conn: &Connection) -> Result<ChainStatus> {
    let mut stmt = conn.prepare(&format!("{SELECT_ROW} ORDER BY seq ASC"))?;
    let rows = stmt.query_map([], read_row)?;

    let mut expected_prev = GENESIS_HASH.to_owned();
    let mut count = 0_u32;

    for (expected_seq, row) in (1_i64..).zip(rows) {
        let row = row?;
        let broken = |reason| ChainStatus::Broken {
            seq: to_u32(row.seq),
            reason,
        };
        if row.seq != expected_seq {
            return Ok(broken(ChainBreak::MissingEntry));
        }
        if row.prev_hash != expected_prev {
            return Ok(broken(ChainBreak::BrokenLink));
        }
        let recomputed = compute_hash(&HashInput {
            prev_hash: &row.prev_hash,
            seq: row.seq,
            ts: &row.ts,
            actor: &row.actor,
            action: &row.action,
            target_kind: row.target_kind.as_deref(),
            target_id: row.target_id.as_deref(),
            details: &row.details,
        });
        if recomputed != row.hash {
            return Ok(broken(ChainBreak::HashMismatch));
        }
        expected_prev = row.hash;
        count += 1;
    }
    Ok(ChainStatus::Valid { entries: count })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> Connection {
        let mut conn = Connection::open_in_memory().expect("sqlite en memoria");
        crate::db::INVESTIGATION_MIGRATIONS
            .to_latest(&mut conn)
            .expect("migración");
        conn
    }

    fn log(conn: &Connection, n: usize) {
        for i in 0..n {
            let entry = NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::NoteAdded,
                target_kind: Some("note"),
                target_id: None,
                details: serde_json::json!({ "i": i }),
            };
            append(conn, "2026-01-01T00:00:00.000Z", &entry).expect("append");
        }
    }

    /// Simula una manipulación externa: desactiva los triggers que protegen la tabla.
    fn tamper(conn: &Connection, sql: &str) {
        conn.execute_batch(&format!(
            "DROP TRIGGER activity_log_no_update; DROP TRIGGER activity_log_no_delete; {sql}"
        ))
        .expect("manipulación");
    }

    #[test]
    fn empty_chain_is_valid() {
        assert_eq!(
            verify(&setup()).ok(),
            Some(ChainStatus::Valid { entries: 0 })
        );
    }

    #[test]
    fn intact_chain_is_valid() {
        let conn = setup();
        log(&conn, 3);
        assert_eq!(verify(&conn).ok(), Some(ChainStatus::Valid { entries: 3 }));
    }

    #[test]
    fn database_rejects_updates_and_deletes() {
        let conn = setup();
        log(&conn, 1);
        assert!(
            conn.execute("UPDATE activity_log SET details = '{}'", [])
                .is_err()
        );
        assert!(conn.execute("DELETE FROM activity_log", []).is_err());
    }

    #[test]
    fn detects_edited_entry() {
        let conn = setup();
        log(&conn, 3);
        tamper(
            &conn,
            "UPDATE activity_log SET details = '{\"i\":99}' WHERE seq = 2;",
        );
        assert_eq!(
            verify(&conn).ok(),
            Some(ChainStatus::Broken {
                seq: 2,
                reason: ChainBreak::HashMismatch
            })
        );
    }

    #[test]
    fn detects_deleted_entry() {
        let conn = setup();
        log(&conn, 3);
        tamper(&conn, "DELETE FROM activity_log WHERE seq = 2;");
        assert_eq!(
            verify(&conn).ok(),
            Some(ChainStatus::Broken {
                seq: 3,
                reason: ChainBreak::MissingEntry
            })
        );
    }

    #[test]
    fn lists_newest_first_with_pagination() {
        let conn = setup();
        log(&conn, 5);
        let first = list(&conn, None, 2).unwrap_or_default();
        assert_eq!(first.iter().map(|e| e.seq).collect::<Vec<_>>(), [5, 4]);
        let next = list(&conn, Some(4), 2).unwrap_or_default();
        assert_eq!(next.iter().map(|e| e.seq).collect::<Vec<_>>(), [3, 2]);
    }
}
