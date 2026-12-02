//! Vistas guardadas del mapa interactivo y entidad de partida de una expansión.

use ghost_core::ActivityAction;
use ghost_core::validation::TextRule;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;
use uuid::Uuid;

use crate::activity::{self, Actor, NewActivity};
use crate::error::{Result, StoreError};
use crate::file::InvestigationFile;
use crate::time_fmt;

/// Nombre de una vista.
pub const VIEW_NAME_RULE: TextRule = TextRule {
    field: "name",
    max_chars: 120,
    required: true,
    multiline: false,
};
/// Tamaño máximo del estado de una vista (las posiciones de miles de nodos caben de sobra).
pub const MAX_VIEW_STATE: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "camelCase")]
pub struct GraphViewRecord {
    pub id: String,
    pub name: String,
    /// Objeto JSON con el estado que define la interfaz.
    pub state: String,
    pub created_at: String,
    pub updated_at: String,
}

/// Entidad sobre la que se lanza un módulo desde el mapa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpansionTarget {
    pub kind: String,
    pub canonical: String,
    pub display: String,
    /// LEI registrado (organizaciones).
    pub lei: Option<String>,
}

impl InvestigationFile {
    pub(crate) fn graph_views(&self) -> Result<Vec<GraphViewRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, name, state, created_at, updated_at FROM graph_view
             ORDER BY name COLLATE NOCASE",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(GraphViewRecord {
                    id: r.get(0)?,
                    name: r.get(1)?,
                    state: r.get(2)?,
                    created_at: r.get(3)?,
                    updated_at: r.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Guarda una vista. Si ya existe una con ese nombre, la sustituye.
    pub(crate) fn save_graph_view(&mut self, name: &str, state: &str) -> Result<GraphViewRecord> {
        let name = VIEW_NAME_RULE.apply(name)?;
        if state.len() > MAX_VIEW_STATE
            || !serde_json::from_str::<serde_json::Value>(state).is_ok_and(|v| v.is_object())
        {
            return Err(StoreError::InvalidViewState);
        }
        let now = time_fmt::now();
        let tx = self.conn.transaction()?;
        let id: String = tx.query_row(
            "INSERT INTO graph_view (id, name, state, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?4)
             ON CONFLICT (name) DO UPDATE SET state = excluded.state,
                 updated_at = excluded.updated_at
             RETURNING id",
            params![Uuid::now_v7().to_string(), name, state, now],
            |r| r.get(0),
        )?;
        activity::append(
            &tx,
            &now,
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::GraphViewSaved,
                target_kind: Some("graph_view"),
                target_id: Some(&id),
                details: serde_json::json!({ "name": name }),
            },
        )?;
        tx.commit()?;
        self.graph_views()?
            .into_iter()
            .find(|v| v.id == id)
            .ok_or_else(|| StoreError::Corrupt("vista recién guardada inexistente".into()))
    }

    pub(crate) fn delete_graph_view(&mut self, id: &str) -> Result<()> {
        let tx = self.conn.transaction()?;
        let name: Option<String> = tx
            .query_row("SELECT name FROM graph_view WHERE id = ?1", [id], |r| {
                r.get(0)
            })
            .optional()?;
        let Some(name) = name else {
            return Err(StoreError::EntityNotFound(id.to_owned()));
        };
        tx.execute("DELETE FROM graph_view WHERE id = ?1", [id])?;
        activity::append(
            &tx,
            &time_fmt::now(),
            &NewActivity {
                actor: Actor::Analyst,
                action: ActivityAction::GraphViewDeleted,
                target_kind: Some("graph_view"),
                target_id: Some(id),
                details: serde_json::json!({ "name": name }),
            },
        )?;
        tx.commit()?;
        Ok(())
    }

    pub(crate) fn expansion_target(&self, entity_id: &str) -> Result<ExpansionTarget> {
        let row: Option<(String, String, String)> = self
            .conn
            .query_row(
                "SELECT kind, canonical_value, display_value FROM entity WHERE id = ?1",
                [entity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let (kind, canonical, display) =
            row.ok_or_else(|| StoreError::EntityNotFound(entity_id.to_owned()))?;
        let lei = self
            .conn
            .query_row(
                "SELECT object_value FROM observation
                 WHERE subject_id = ?1 AND predicate = 'org.lei' AND object_value IS NOT NULL
                 ORDER BY observed_at DESC LIMIT 1",
                [entity_id],
                |r| r.get(0),
            )
            .optional()?;
        Ok(ExpansionTarget {
            kind,
            canonical,
            display,
            lei,
        })
    }
}

#[cfg(test)]
mod tests {
    use ghost_core::{NewInvestigation, OpsecProfile};

    use crate::Workspace;

    #[test]
    fn views_are_saved_replaced_listed_and_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let ws = Workspace::open(dir.path(), "test").unwrap();
        let id = ws
            .create(&NewInvestigation {
                name: "Mapa".into(),
                objective: "Test".into(),
                description: String::new(),
                opsec_profile: OpsecProfile::Standard,
            })
            .unwrap()
            .id;
        let first = ws
            .save_graph_view(id, " Infra ", r#"{"hidden":[]}"#)
            .unwrap();
        assert_eq!(first.name, "Infra");
        let replaced = ws
            .save_graph_view(id, "Infra", r#"{"hidden":["ip"]}"#)
            .unwrap();
        assert_eq!(replaced.id, first.id);
        assert_eq!(replaced.state, r#"{"hidden":["ip"]}"#);
        assert_eq!(ws.graph_views(id).unwrap().len(), 1);
        assert!(ws.save_graph_view(id, "X", "[1]").is_err());
        assert!(ws.save_graph_view(id, "X", "no es json").is_err());
        assert!(ws.save_graph_view(id, "  ", "{}").is_err());

        ws.delete_graph_view(id, &first.id).unwrap();
        assert!(ws.graph_views(id).unwrap().is_empty());
        let actions: Vec<String> = ws
            .activity(id, None, 5)
            .unwrap()
            .into_iter()
            .map(|e| e.action)
            .collect();
        assert_eq!(
            &actions[..3],
            ["graph_view.deleted", "graph_view.saved", "graph_view.saved"]
        );
    }
}
