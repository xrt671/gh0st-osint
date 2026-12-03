import { describe, expect, it } from "vitest";
import { buildGraph } from "../features/graph/model";
import type { GraphPalette } from "../features/graph/palette";
import { entityToken, NEUTRAL_TOKEN } from "./categories";
import { type JobState, reduceJobEvent } from "./job";
import type { GraphEdge, GraphNode } from "./types";

const initial = (): JobState => ({
  running: true,
  jobId: null,
  target: null,
  status: null,
  error: null,
  steps: {
    dns: { phase: "waiting", warnings: [], notes: [] },
    registration: { phase: "waiting", warnings: [], notes: [] },
    certificate_transparency: { phase: "waiting", warnings: [], notes: [] },
    asn: { phase: "waiting", warnings: [], notes: [] },
    reverse_dns: { phase: "waiting", warnings: [], notes: [] },
    geolocation: { phase: "waiting", warnings: [], notes: [] },
    tls: { phase: "waiting", warnings: [], notes: [] },
    email_address: { phase: "waiting", warnings: [], notes: [] },
    mail_dns: { phase: "waiting", warnings: [], notes: [] },
    dkim: { phase: "waiting", warnings: [], notes: [] },
    breaches: { phase: "waiting", warnings: [], notes: [] },
    file_metadata: { phase: "waiting", warnings: [], notes: [] },
    lei: { phase: "waiting", warnings: [], notes: [] },
    wikidata: { phase: "waiting", warnings: [], notes: [] },
    virustotal: { phase: "waiting", warnings: [], notes: [] },
    abusech: { phase: "waiting", warnings: [], notes: [] },
    abuseipdb: { phase: "waiting", warnings: [], notes: [] },
    otx: { phase: "waiting", warnings: [], notes: [] },
    greynoise: { phase: "waiting", warnings: [], notes: [] },
    internetdb: { phase: "waiting", warnings: [], notes: [] },
    tor_exit: { phase: "waiting", warnings: [], notes: [] },
    custom: { phase: "waiting", warnings: [], notes: [] },
  },
});

describe("reduceJobEvent", () => {
  it("registra la alternativa usada cuando falla la fuente principal", () => {
    const state = reduceJobEvent(initial(), {
      type: "step_fallback",
      step: "certificate_transparency",
      from: "crt.sh",
      to: "CertSpotter",
      reason: "HTTP 502",
    });
    expect(state.steps.certificate_transparency).toMatchObject({
      phase: "fallback",
      fallbackFrom: "crt.sh",
      source: "CertSpotter",
    });
    expect(state.steps.dns.phase).toBe("waiting");
  });

  it("conserva el perfil que bloqueó un paso", () => {
    const state = reduceJobEvent(initial(), {
      type: "step_skipped",
      step: "dns",
      reason: { kind: "opsec_blocked", profile: "strict", class: "target_indirect" },
    });
    expect(state.steps.dns).toMatchObject({
      phase: "skipped",
      code: "opsec_blocked",
      message: "strict",
    });
  });

  it("separa avisos de notas", () => {
    const state = reduceJobEvent(initial(), {
      type: "step_finished",
      step: "certificate_transparency",
      source: "crt.sh",
      stats: { observations: 5, newEntities: 5, relationships: 5 },
      warnings: [],
      notes: ["4 valores ignorados"],
    });
    expect(state.steps.certificate_transparency.warnings).toEqual([]);
    expect(state.steps.certificate_transparency.notes).toEqual(["4 valores ignorados"]);
  });
});

const T = "2026-12-01T10:00:00.000Z";

function node(id: string, kind: string, label: string, role: string | null = null): GraphNode {
  return {
    id,
    key: `${kind}:${label}`,
    kind,
    role,
    label,
    firstSeen: T,
    lastSeen: T,
    confidence: 0.7,
    sources: ["DNS"],
  };
}

function edge(id: string, source: string, target: string, kind: string): GraphEdge {
  return {
    id,
    source,
    target,
    kind,
    status: "observed",
    confidence: 0.7,
    firstSeen: T,
    lastSeen: T,
    sources: ["DNS"],
    ruleId: null,
  };
}

describe("buildGraph", () => {
  it("crea nodos y aristas y descarta aristas huérfanas", () => {
    const graph = buildGraph({
      nodes: [node("a", "domain", "example.com"), node("b", "ip", "192.0.2.1")],
      edges: [edge("e1", "a", "b", "resolves_to"), edge("e2", "a", "missing", "has_ns")],
      truncated: false,
    });
    expect(graph.order).toBe(2);
    expect(graph.size).toBe(1);
    expect(graph.getNodeAttribute("a", "size")).toBeGreaterThan(3);
    expect(graph.getNodeAttribute("a", "sources")).toEqual(["DNS"]);
  });

  it("colorea por papel y admite tipos sin color propio", () => {
    // Paleta que devuelve el token pedido: comprueba qué color del tema recibe cada nodo.
    const palette = {
      node: (category: string) => entityToken(category),
      edge: (status: string) => status,
    } as GraphPalette;
    const graph = buildGraph(
      {
        nodes: [
          node("s", "domain", "www.example.com", "subdomain"),
          node("p", "phone", "+34600000000"),
        ],
        edges: [edge("e", "s", "p", "uses_phone")],
        truncated: false,
      },
      {},
      { palette },
    );
    expect(graph.getNodeAttribute("s", "color")).toBe("--cat-domain-alt");
    expect(graph.getNodeAttribute("p", "color")).toBe(NEUTRAL_TOKEN);
  });

  it("la disposición inicial es determinista", () => {
    const data = {
      nodes: [node("x", "domain", "x")],
      edges: [],
      truncated: false,
    };
    expect(buildGraph(data).getNodeAttribute("x", "x")).toBe(
      buildGraph(data).getNodeAttribute("x", "x"),
    );
  });
});
