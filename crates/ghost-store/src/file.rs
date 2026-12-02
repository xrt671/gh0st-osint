//! Operaciones sobre un archivo de investigación `.gh0st`.

use std::path::Path;

use ghost_core::investigation::{InvestigationPatch, NOTE_RULE, NewInvestigation};
use ghost_core::{ActivityAction, InvestigationId, OpsecProfile};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use uuid::Uuid;

use crate::activity::{self, Actor, NewActivity};
use crate::db::{self, INVESTIGATION_APP_ID, INVESTIGATION_MIGRATIONS, Mode};
use crate::error::{Result, StoreError};
use crate::model::{ActivityEntry, ChainStatus, InvestigationMeta, InvestigationStats, Note};
use crate::time_fmt;

#[derive(Debug)]
pub(crate) struct InvestigationFile {
    pub(crate) conn: Connection,
}

impl InvestigationFile {
    /// Crea un archivo nuevo con sus metadatos y la primera entrada del historial.
    pub(crate) fn create(
        path: &Path,
        id: InvestigationId,
        new: &NewInvestigation,
        app_version: &str,
    ) -> Result<(Self, InvestigationMeta)> {
        let mut conn = db::connect(path, Mode::Create)?;
        db::migrate(&mut conn, &INVESTIGATION_MIGRATIONS, INVESTIGATION_APP_ID)?;

        let now = time_fmt::now();
        let meta = InvestigationMeta {
            id,
            name: new.name.clone(),
            objective: new.objective.clone(),
            description: new.description.clone(),
            opsec_profile: new.opsec_profile,
            created_at: now.clone(),
            updated_at: now.clone(),
            created_with: app_version.to_owned(),
        };

        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO investigation_meta (singleton, id, name, objective, description,
                 opsec_profile, created_at, updated_at, created_with)
             VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                meta.id.to_string(),
                meta.name,
                meta.objective,
                meta.description,
                meta.opsec_profile.as_str(),
                meta.created_at,
                meta.updated_at,
                meta.created_with
            ],
        )?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::InvestigationCreated,
                target_kind: Some("investigation"),
                target_id: None,
                details: json!({ "name": meta.name, "opsecProfile": meta.opsec_profile.as_str() }),
            },
        )?;
        tx.commit()?;
        Ok((Self { conn }, meta))
    }

    /// Abre un archivo existente y lo migra a la versión actual del esquema.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if !path.is_file() {
            return Err(StoreError::FileMissing(path.to_path_buf()));
        }
        let mut conn = db::connect(path, Mode::Existing)?;
        if db::application_id(&conn)? != INVESTIGATION_APP_ID {
            return Err(StoreError::IncompatibleFile(
                "no es un archivo .gh0st".into(),
            ));
        }
        db::migrate(&mut conn, &INVESTIGATION_MIGRATIONS, INVESTIGATION_APP_ID)?;
        Ok(Self { conn })
    }

    /// Valida un archivo ajeno sin modificarlo y devuelve sus metadatos.
    pub(crate) fn inspect_foreign(path: &Path) -> Result<InvestigationMeta> {
        let conn = db::connect(path, Mode::ReadOnly).map_err(|_| {
            StoreError::IncompatibleFile("no se pudo abrir como base de datos SQLite".into())
        })?;
        let app_id = db::application_id(&conn)
            .map_err(|_| StoreError::IncompatibleFile("no es una base de datos SQLite".into()))?;
        if app_id != INVESTIGATION_APP_ID {
            return Err(StoreError::IncompatibleFile(
                "no es un archivo .gh0st".into(),
            ));
        }
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if usize::try_from(version).map_or(true, |v| v > db::INVESTIGATION_SCHEMA_VERSION) {
            return Err(StoreError::NewerSchema);
        }
        let integrity: String = conn.pragma_query_value(None, "integrity_check", |r| r.get(0))?;
        if integrity != "ok" {
            return Err(StoreError::Corrupt(format!("integrity_check: {integrity}")));
        }
        read_meta(&conn)
    }

    pub(crate) fn meta(&self) -> Result<InvestigationMeta> {
        read_meta(&self.conn)
    }

    pub(crate) fn update_meta(&mut self, patch: &InvestigationPatch) -> Result<InvestigationMeta> {
        let current = self.meta()?;
        let mut changed = serde_json::Map::new();
        let mut next = current.clone();

        if let Some(name) = &patch.name
            && *name != current.name
        {
            changed.insert("name".into(), json!({ "from": current.name, "to": name }));
            next.name.clone_from(name);
        }
        if let Some(objective) = &patch.objective
            && *objective != current.objective
        {
            changed.insert(
                "objective".into(),
                json!({ "from": current.objective, "to": objective }),
            );
            next.objective.clone_from(objective);
        }
        if let Some(description) = &patch.description
            && *description != current.description
        {
            changed.insert("description".into(), json!({ "changed": true }));
            next.description.clone_from(description);
        }
        if let Some(profile) = patch.opsec_profile
            && profile != current.opsec_profile
        {
            changed.insert(
                "opsecProfile".into(),
                json!({ "from": current.opsec_profile.as_str(), "to": profile.as_str() }),
            );
            next.opsec_profile = profile;
        }
        if changed.is_empty() {
            return Ok(current);
        }

        let now = time_fmt::now();
        next.updated_at.clone_from(&now);
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE investigation_meta
             SET name = ?1, objective = ?2, description = ?3, opsec_profile = ?4, updated_at = ?5
             WHERE singleton = 1",
            params![
                next.name,
                next.objective,
                next.description,
                next.opsec_profile.as_str(),
                next.updated_at
            ],
        )?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::InvestigationUpdated,
                target_kind: Some("investigation"),
                target_id: None,
                details: serde_json::Value::Object(changed),
            },
        )?;
        tx.commit()?;
        Ok(next)
    }

    /// Da a una copia (duplicado) su propia identidad y lo registra en su historial.
    pub(crate) fn reidentify_as_duplicate(
        &mut self,
        new_id: InvestigationId,
        new_name: &str,
        source: &InvestigationMeta,
    ) -> Result<InvestigationMeta> {
        let now = time_fmt::now();
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE investigation_meta SET id = ?1, name = ?2, created_at = ?3, updated_at = ?3
             WHERE singleton = 1",
            params![new_id.to_string(), new_name, now],
        )?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::InvestigationDuplicated,
                target_kind: Some("investigation"),
                target_id: None,
                details: json!({ "sourceId": source.id.to_string(), "sourceName": source.name }),
            },
        )?;
        tx.commit()?;
        self.meta()
    }

    pub(crate) fn log_system(
        &self,
        action: ActivityAction,
        details: serde_json::Value,
    ) -> Result<()> {
        activity::append(
            &self.conn,
            &time_fmt::now(),
            &NewActivity {
                actor: Actor::System,
                action,
                target_kind: Some("investigation"),
                target_id: None,
                details,
            },
        )
    }

    /// Copia consistente y compactada del archivo (incluye cambios pendientes del WAL).
    pub(crate) fn vacuum_into(&self, dest: &Path) -> Result<()> {
        let dest = dest
            .to_str()
            .ok_or_else(|| StoreError::Io(std::io::Error::other("ruta de destino no UTF-8")))?;
        self.conn.execute("VACUUM INTO ?1", [dest])?;
        Ok(())
    }

    pub(crate) fn stats(&self) -> Result<InvestigationStats> {
        let count = |table: &str| -> Result<u32> {
            let n: i64 =
                self.conn
                    .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))?;
            Ok(u32::try_from(n).unwrap_or(u32::MAX))
        };
        Ok(InvestigationStats {
            entities: count("entity")?,
            relationships: count("relationship")?,
            observations: count("observation")?,
            sources: count("source")?,
            notes: count("note")?,
            activity_entries: count("activity_log")?,
        })
    }

    // ── Notas de la investigación ─────────────────────────────────────────────────────────

    pub(crate) fn notes(&self) -> Result<Vec<Note>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, body, created_at, updated_at FROM note
             WHERE target_kind = 'investigation' ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?;
        let mut notes = Vec::new();
        for row in rows {
            let (id, body, created_at, updated_at) = row?;
            let id = Uuid::parse_str(&id).map_err(|e| StoreError::Corrupt(e.to_string()))?;
            notes.push(Note {
                id,
                body,
                created_at,
                updated_at,
            });
        }
        Ok(notes)
    }

    pub(crate) fn add_note(&mut self, body: &str) -> Result<Note> {
        let body = NOTE_RULE.apply(body)?;
        let now = time_fmt::now();
        let note = Note {
            id: Uuid::now_v7(),
            body,
            created_at: now.clone(),
            updated_at: now.clone(),
        };
        let id = note.id.to_string();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO note (id, target_kind, target_id, body, created_at, updated_at)
             VALUES (?1, 'investigation', NULL, ?2, ?3, ?3)",
            params![id, note.body, now],
        )?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::NoteAdded,
                target_kind: Some("note"),
                target_id: Some(&id),
                details: json!({ "chars": note.body.chars().count() }),
            },
        )?;
        tx.commit()?;
        Ok(note)
    }

    pub(crate) fn update_note(&mut self, note_id: Uuid, body: &str) -> Result<Note> {
        let body = NOTE_RULE.apply(body)?;
        let now = time_fmt::now();
        let id = note_id.to_string();
        let tx = self.conn.transaction()?;
        let created_at: Option<String> = tx
            .query_row(
                "UPDATE note SET body = ?1, updated_at = ?2 WHERE id = ?3 RETURNING created_at",
                params![body, now, id],
                |r| r.get(0),
            )
            .optional()?;
        let created_at = created_at.ok_or(StoreError::NoteNotFound(note_id))?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::NoteUpdated,
                target_kind: Some("note"),
                target_id: Some(&id),
                details: json!({ "chars": body.chars().count() }),
            },
        )?;
        tx.commit()?;
        Ok(Note {
            id: note_id,
            body,
            created_at,
            updated_at: now,
        })
    }

    pub(crate) fn delete_note(&mut self, note_id: Uuid) -> Result<()> {
        let now = time_fmt::now();
        let id = note_id.to_string();
        let tx = self.conn.transaction()?;
        if tx.execute("DELETE FROM note WHERE id = ?1", [&id])? == 0 {
            return Err(StoreError::NoteNotFound(note_id));
        }
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::NoteDeleted,
                target_kind: Some("note"),
                target_id: Some(&id),
                details: json!({}),
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    // ── Historial ─────────────────────────────────────────────────────────────────────────

    pub(crate) fn activity(&self, before: Option<u32>, limit: u32) -> Result<Vec<ActivityEntry>> {
        activity::list(&self.conn, before, limit)
    }

    pub(crate) fn verify_activity(&self) -> Result<ChainStatus> {
        activity::verify(&self.conn)
    }
}

fn read_meta(conn: &Connection) -> Result<InvestigationMeta> {
    let row = conn
        .query_row(
            "SELECT id, name, objective, description, opsec_profile, created_at, updated_at,
                    created_with
             FROM investigation_meta WHERE singleton = 1",
            [],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get::<_, String>(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            },
        )
        .optional()
        .map_err(|_| {
            StoreError::IncompatibleFile("faltan los metadatos de la investigación".into())
        })?
        .ok_or_else(|| StoreError::Corrupt("faltan los metadatos de la investigación".into()))?;

    let (id, name, objective, description, profile, created_at, updated_at, created_with) = row;
    Ok(InvestigationMeta {
        id: id
            .parse()
            .map_err(|e: uuid::Error| StoreError::Corrupt(e.to_string()))?,
        name,
        objective,
        description,
        opsec_profile: OpsecProfile::parse(&profile)
            .ok_or_else(|| StoreError::Corrupt(format!("perfil OPSEC desconocido: {profile}")))?,
        created_at,
        updated_at,
        created_with,
    })
}
