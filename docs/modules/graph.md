# Interactive map (graph)

Code:
- `ui/features/graph/`
- `crates/ghost-engine/src/expand.rs`
- `crates/ghost-store/src/graph_views.rs`
- `src-tauri/src/commands/graph.rs`

## What it does

Shows every entity and relationship in the investigation (at most 5,000 relationships, the ones
with the highest confidence) on a map.

- **Nodes**: color indicates the kind or role; size, the degree.
- **Edges**: color indicates the status (observed, corroborated, inferred, disputed).
- **Parallel relationships**: there may be several relationships of different types between two
  entities, and all of them are drawn (multigraph).
- **Refuted**: not shown.

| Action | How |
|---|---|
| See an entity's provenance | Click the node: the inspector shows relationships and observations with their original artifact |
| See why a relationship exists | Click the edge: status, sources or rule, and the full explanation ("Why?") |
| **Investigate from a node** | "Investigate from here" panel: the modules its entity kind accepts |
| Search | "Search entity…" field: selects and centers the node |
| Filter | By kind or role, by relationship status and by minimum confidence |
| Neighborhood | "Show neighborhood…" at 1, 2 or 3 hops |
| Path | "Path to…" and click another entity: shortest path over what is visible, highlighted |
| Highlight neighbors | Hovering a node dims everything not connected to it |
| Arrange | Drag nodes; "Re-layout" recomputes the layout from scratch |
| Saved views | Filters, positions and camera, named, inside the investigation |
| Export | PNG (what is visible), JSON with provenance or GraphML (Gephi, yEd, Cytoscape…) |

## Module registry by entity kind

`ghost_engine::modules_for` says which modules each kind accepts:

| Kind | Modules |
|---|---|
| `domain` | Domain (DNS, registration, CT), Certificate (CT inventory), Email (the domain's mail configuration), Threat |
| `ip` | IP (RIR, ASN, reverse DNS, geolocation), Threat |
| `email` | Email (address, domain mail, DKIM, breaches with a key) |
| `organization` | Organization (GLEIF + Wikidata), only if it has a registered LEI |
| `document`, `indicator` | Threat (hash) |

Each module's default configuration is used, with two guarantees:

- **No direct contact**: expansion never adds `target_direct` steps. The TLS handshake, for
  example, is only launched from Certificate Intelligence. A test checks this.
- **OPSEC profile**: each module applies it as usual; what is blocked is shown as skipped.

New data goes through the same store as everything else: entities are deduplicated by key and
relationships by `(source, target, type)`. The positions of nodes already placed are kept: new
ones appear next to a neighbor and only they are repositioned.

Inferences are recomputed after every run, so an expansion may also add inferred
relationships.

## Saved views (schema v5)

- `graph_view` table:
  - `name` is unique; saving with an existing name replaces the view.
  - `state` is a JSON object (filters, positions, camera) of at most 4 MB.
- Saving and deleting are recorded in the activity log (`graph_view.saved` and
  `graph_view.deleted`).
- An old or incomplete view is read with default values (`parseViewState`).

## Export

- The interface generates the content (base64 PNG, JSON or GraphML) and Rust writes it **only to
  the path the user picks in the system dialog**. The WebView never specifies paths.
- The extension is forced according to the format, and there is a 64 MB limit.
- **What is visible** is exported: if there are filters, the file contains only what passes them.
- The JSON includes, for each node:
  - key, kind, confidence, sources, dates and position.

  And for each relationship:
  - status, confidence, rule (if inferred), sources and dates.

## Detached window

The detachable graph window is **read-only**:

- It can browse, filter, load views and export.
- It cannot launch modules, save views or make decisions on relationships.
- Its capability (`capabilities/graph.json`) does not grant those commands.

## Known limitations

- The PNG export is of the current framing, at screen resolution.
- Parallel relationships are drawn on top of each other (straight). To pick a specific one, the
  inspector is better.
- With more than 5,000 relationships, the ones with the highest confidence are shown (warning on
  the map).
- The layout (ForceAtlas2) is computed in a Web Worker from 300 entities upwards, so as not to
  block the interface; below that, on the main thread.
