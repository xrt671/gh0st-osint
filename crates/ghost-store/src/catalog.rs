//! `catalog.db`: índice de investigaciones y auditoría de la aplicación.

use std::path::Path;

use ghost_core::{InvestigationId, OpsecProfile};
use rusqlite::{Connection, OptionalExtension, params};

use crate::db::{self, CATALOG_APP_ID, CATALOG_MIGRATIONS, Mode};
use crate::error::{Result, StoreError};
use crate::model::InvestigationMeta;
use crate::time_fmt;

#[derive(Debug, Clone)]
pub(crate) struct CatalogRow {
    pub id: InvestigationId,
    pub name: String,
    pub objective: String,
    pub opsec_profile: OpsecProfile,
    pub file_name: String,
    pub created_at: String,
    pub updated_at: String,
    pub last_opened_at: Option<String>,
}

#[derive(Debug)]
pub(crate) struct Catalog {
    conn: Connection,
}

const SELECT: &str = "SELECT id, name, objective, opsec_profile, file_name, created_at, \
                      updated_at, last_opened_at FROM investigation";

fn read_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<(String, CatalogRowRaw)> {
    Ok((
        r.get(0)?,
        CatalogRowRaw {
            name: r.get(1)?,
            objective: r.get(2)?,
            opsec_profile: r.get(3)?,
            file_name: r.get(4)?,
            created_at: r.get(5)?,
            updated_at: r.get(6)?,
            last_opened_at: r.get(7)?,
        },
    ))
}

struct CatalogRowRaw {
    name: String,
    objective: String,
    opsec_profile: String,
    file_name: String,
    created_at: String,
    updated_at: String,
    last_opened_at: Option<String>,
}

fn decode((id, raw): (String, CatalogRowRaw)) -> Result<CatalogRow> {
    Ok(CatalogRow {
        id: id
            .parse()
            .map_err(|e: uuid::Error| StoreError::Corrupt(e.to_string()))?,
        name: raw.name,
        objective: raw.objective,
        opsec_profile: OpsecProfile::parse(&raw.opsec_profile).unwrap_or_default(),
        file_name: raw.file_name,
        created_at: raw.created_at,
        updated_at: raw.updated_at,
        last_opened_at: raw.last_opened_at,
    })
}

impl Catalog {
    pub(crate) fn open(path: &Path) -> Result<Self> {
        let mut conn = db::connect(path, Mode::Create)?;
        db::migrate(&mut conn, &CATALOG_MIGRATIONS, CATALOG_APP_ID)?;
        Ok(Self { conn })
    }

    pub(crate) fn list(&self) -> Result<Vec<CatalogRow>> {
        let mut stmt = self.conn.prepare(&format!(
            "{SELECT} ORDER BY coalesce(last_opened_at, updated_at) DESC"
        ))?;
        let rows = stmt.query_map([], read_row)?;
        rows.map(|row| decode(row?)).collect()
    }

    pub(crate) fn get(&self, id: InvestigationId) -> Result<CatalogRow> {
        self.conn
            .query_row(
                &format!("{SELECT} WHERE id = ?1"),
                [id.to_string()],
                read_row,
            )
            .optional()?
            .map(decode)
            .transpose()?
            .ok_or(StoreError::NotFound(id))
    }

    pub(crate) fn contains(&self, id: InvestigationId) -> Result<bool> {
        Ok(self
            .conn
            .query_row(
                "SELECT 1 FROM investigation WHERE id = ?1",
                [id.to_string()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    pub(crate) fn insert(&self, meta: &InvestigationMeta, file_name: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO investigation
                (id, name, objective, opsec_profile, file_name, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                meta.id.to_string(),
                meta.name,
                meta.objective,
                meta.opsec_profile.as_str(),
                file_name,
                meta.created_at,
                meta.updated_at
            ],
        )?;
        Ok(())
    }

    /// Actualiza la caché del catálogo con los metadatos del archivo (fuente de verdad).
    pub(crate) fn sync(&self, meta: &InvestigationMeta) -> Result<()> {
        self.conn.execute(
            "UPDATE investigation SET name = ?2, objective = ?3, opsec_profile = ?4,
                 updated_at = ?5
             WHERE id = ?1",
            params![
                meta.id.to_string(),
                meta.name,
                meta.objective,
                meta.opsec_profile.as_str(),
                meta.updated_at
            ],
        )?;
        Ok(())
    }

    pub(crate) fn touch_opened(&self, id: InvestigationId) -> Result<()> {
        self.conn.execute(
            "UPDATE investigation SET last_opened_at = ?2 WHERE id = ?1",
            params![id.to_string(), time_fmt::now()],
        )?;
        Ok(())
    }

    pub(crate) fn remove(&self, id: InvestigationId) -> Result<()> {
        self.conn
            .execute("DELETE FROM investigation WHERE id = ?1", [id.to_string()])?;
        Ok(())
    }

    pub(crate) fn setting<T: serde::de::DeserializeOwned>(&self, key: &str) -> Result<Option<T>> {
        let value: Option<String> = self
            .conn
            .query_row("SELECT value FROM setting WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?;
        value
            .map(|v| {
                serde_json::from_str(&v)
                    .map_err(|e| StoreError::Corrupt(format!("ajuste {key}: {e}")))
            })
            .transpose()
    }

    pub(crate) fn set_setting<T: serde::Serialize>(&self, key: &str, value: &T) -> Result<()> {
        let json = serde_json::to_string(value).map_err(|e| StoreError::Corrupt(e.to_string()))?;
        self.conn.execute(
            "INSERT INTO setting (key, value) VALUES (?1, ?2)
             ON CONFLICT (key) DO UPDATE SET value = excluded.value",
            params![key, json],
        )?;
        Ok(())
    }

    pub(crate) fn audit(
        &self,
        action: &str,
        id: Option<InvestigationId>,
        details: &serde_json::Value,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit_event (ts, action, investigation_id, details) VALUES (?1, ?2, ?3, ?4)",
            params![time_fmt::now(), action, id.map(|i| i.to_string()), details.to_string()],
        )?;
        Ok(())
    }
}
