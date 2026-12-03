import type { Page } from "@playwright/test";

/**
 * Sustituye el puente IPC de Tauri en el navegador: la interfaz se prueba en Chromium real
 * (WebGL, workers, CSP, carga diferida) con respuestas fijas del motor. Cada invocación queda
 * en `window.__GH0ST_CALLS__` para comprobar qué pidió la interfaz.
 */
export interface MockOptions {
  /** Entidades del grafo sintético (0: sin grafo). */
  graphNodes?: number;
}

export const INVESTIGATION_ID = "0192f3c4-0000-7000-8000-000000000001";
const T = "2026-12-01T10:00:00.000Z";

export async function installTauriMock(page: Page, options: MockOptions = {}) {
  await page.addInitScript(
    ({ id, t, graphNodes }) => {
      const summary = {
        id,
        name: "ACME",
        objective: "Mapear la infraestructura pública",
        opsecProfile: "standard",
        createdAt: t,
        updatedAt: t,
        lastOpenedAt: t,
        fileMissing: false,
      };

      // Grafo sintético: dominios encadenados a IP y a una organización común.
      const nodes: unknown[] = [];
      const edges: unknown[] = [];
      for (let i = 0; i < graphNodes; i++) {
        const kind = i % 3 === 0 ? "ip" : "domain";
        const label = kind === "ip" ? `198.51.${(i >> 8) & 255}.${i & 255}` : `host${i}.example`;
        nodes.push({
          id: `n${i}`,
          key: `${kind}:${label}`,
          kind,
          role: null,
          label,
          firstSeen: t,
          lastSeen: t,
          confidence: 0.8,
          sources: ["DNS"],
        });
        if (i > 0) {
          edges.push({
            id: `e${i}`,
            source: `n${i}`,
            target: `n${Math.floor(i / 2)}`,
            kind: "resolves_to",
            status: i % 7 === 0 ? "inferred" : "observed",
            confidence: 0.7,
            firstSeen: t,
            lastSeen: t,
            sources: ["DNS"],
            ruleId: i % 7 === 0 ? "domain.official_website" : null,
          });
        }
      }

      const responses: Record<string, unknown> = {
        set_appearance: null,
        set_language: null,
        app_info: {
          name: "GH0ST",
          version: "0.1.0",
          buildProfile: "debug",
          os: "windows",
          arch: "x86_64",
          dataDir: "C:/datos",
          logDir: "C:/datos/logs",
          updaterEnabled: true,
          updaterBlock: null,
        },
        check_for_update: null,
        list_investigations: [summary],
        get_investigation: {
          meta: { ...summary, description: "", createdWith: "0.1.0" },
          stats: {
            entities: graphNodes,
            relationships: edges.length,
            observations: 0,
            sources: 1,
            notes: 0,
            activityEntries: 1,
          },
          filePath: `C:/datos/${id}.gh0st`,
          fileSizeBytes: 4096,
        },
        get_graph: { nodes, edges, truncated: false },
        list_graph_views: [],
        list_expansions: [
          {
            module: "domain",
            steps: ["dns", "registration", "certificate_transparency"],
            blocked: null,
          },
        ],
        get_entity_provenance: {
          entity: { id: "n1", kind: "domain", value: "host1.example", firstSeen: t, lastSeen: t },
          relationships: [],
          observations: [],
          truncated: false,
        },
        get_inference_overview: { rules: [], items: [], truncated: false },
        list_notes: [],
        list_activity: [],
        verify_activity: { status: "valid", entries: 1 },
        get_api_keys: [{ key: "hibp_api_key", configured: false, error: null }],
        list_custom_sources: [],
        get_network_settings: { dohProvider: "cloudflare", proxyUrl: null },
        get_geo_db_status: {
          installed: false,
          databaseType: null,
          buildDate: null,
          installedAt: null,
          origin: null,
          release: null,
          sizeBytes: null,
          attribution: "IP Geolocation by DB-IP",
          attributionUrl: "https://db-ip.com",
        },
        list_investigated_domains: [],
        list_investigated_ips: [],
        list_ip_candidates: [],
        list_certificate_targets: [],
        list_email_targets: [],
        list_metadata_documents: [],
        list_organizations: [],
        list_threat_targets: [],
        preview_report: {
          targets: 1,
          facts: 2,
          relationships: edges.length,
          runs: 1,
          sources: 1,
          threats: 0,
          decisions: 0,
          notes: 0,
          evidence: 3,
        },
        export_report: "C:/informes/acme.pdf",
      };

      const calls: { cmd: string; args: unknown }[] = [];
      let nextCallback = 0;
      Object.assign(window, {
        __GH0ST_CALLS__: calls,
        __TAURI_INTERNALS__: {
          metadata: {
            currentWindow: { label: "main" },
            currentWebview: { windowLabel: "main", label: "main" },
          },
          transformCallback(callback: (payload: unknown) => void) {
            nextCallback += 1;
            (window as unknown as Record<string, unknown>)[`_${nextCallback}`] = callback;
            return nextCallback;
          },
          unregisterCallback(callbackId: number) {
            delete (window as unknown as Record<string, unknown>)[`_${callbackId}`];
          },
          convertFileSrc: (path: string) => path,
          async invoke(cmd: string, args: unknown) {
            calls.push({ cmd, args });
            if (!(cmd in responses)) {
              throw {
                code: "internal",
                message: `sin simulación: ${cmd}`,
                field: null,
                reason: null,
              };
            }
            return structuredClone(responses[cmd]);
          },
        },
      });
      // Preferencias de la interfaz: español e investigación activa. El tema elegido se
      // conserva entre recargas (la prueba de temas lo comprueba).
      const previous = JSON.parse(localStorage.getItem("ghost.ui") ?? "null")?.state ?? {};
      localStorage.setItem(
        "ghost.ui",
        JSON.stringify({
          state: { language: "es", activeInvestigationId: id, theme: previous.theme },
          version: 0,
        }),
      );
    },
    { id: INVESTIGATION_ID, t: T, graphNodes: options.graphNodes ?? 0 },
  );
}

/** Comandos que la interfaz ha invocado. */
export function calls(page: Page) {
  return page.evaluate(
    () =>
      (window as unknown as { __GH0ST_CALLS__: { cmd: string; args: unknown }[] }).__GH0ST_CALLS__,
  );
}
