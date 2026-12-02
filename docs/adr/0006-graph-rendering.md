# ADR 0006 — Graph with Sigma.js + graphology

- Status: accepted

## Decision

Sigma.js (WebGL; version 4) for rendering and graphology for the model and the
algorithms (ForceAtlas2 in a web worker, Louvain, shortest paths).

## Alternatives

- Cytoscape.js: very complete, but Canvas-based; degrades beyond ~5,000 nodes.
- vis-network: slow with medium-sized graphs.
- React Flow: designed for diagrams, not network analysis.

## Consequences

- The backend sends subgraphs; expansion is on demand and high-degree nodes are aggregated.
- WebGL performance on WebKitGTK (Linux) was validated with the interactive map.
