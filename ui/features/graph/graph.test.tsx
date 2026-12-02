import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import type { GraphData, GraphEdge, GraphNode, JobEvent } from "../../lib/types";
import { type MockCommands, mockCommands, ok, renderApp, summary } from "../../test/render";
import { DEFAULT_FILTERS, parseViewState, visibleElements } from "./filters";
import { buildGraph, neighborhood, positionsOf, shortestPath, toGraphMl, toJson } from "./model";

const commands: MockCommands = mockCommands();
vi.mock("../../bindings", () => ({ commands }));
vi.mock("@tauri-apps/api/core", () => ({
  Channel: class {
    onmessage: (event: JobEvent) => void = () => undefined;
  },
}));
// jsdom no tiene WebGL: un renderizador falso basta para probar el panel.
vi.mock("sigma", () => ({
  DEFAULT_STYLES: { nodes: {}, edges: {} },
  default: class {
    on() {
      return this;
    }
    once() {
      return this;
    }
    setNodesState() {
      return this;
    }
    setEdgesState() {
      return this;
    }
    refresh() {
      return this;
    }
    kill() {}
    getNodeDisplayData() {
      return { x: 0, y: 0 };
    }
    getCamera() {
      return {
        getState: () => ({ x: 0.5, y: 0.5, ratio: 1, angle: 0 }),
        setState: () => undefined,
        animate: () => Promise.resolve(),
      };
    }
  },
}));

const { useUiStore } = await import("../../app/ui-store");

const T = "2026-12-01T10:00:00.000Z";
const investigation = summary({ name: "Mapa" });

function node(id: string, kind: string, label: string, role: string | null = null): GraphNode {
  return {
    id,
    key: `${kind}:${label}`,
    kind,
    role,
    label,
    firstSeen: T,
    lastSeen: T,
    confidence: 0.8,
    sources: ["DNS"],
  };
}

function edge(
  id: string,
  source: string,
  target: string,
  kind: string,
  status = "observed",
  confidence = 0.8,
): GraphEdge {
  return {
    id,
    source,
    target,
    kind,
    status,
    confidence,
    firstSeen: T,
    lastSeen: T,
    sources: ["DNS"],
    ruleId: status === "inferred" ? "domain.official_website" : null,
  };
}

/** example.com → 192.0.2.1 → AS64500; example.com ← Example Inc (inferida, 30 %). */
function data(): GraphData {
  return {
    nodes: [
      node("d", "domain", "example.com"),
      node("i", "ip", "192.0.2.1"),
      node("a", "asn", "AS64500"),
      node("o", "organization", "Example <Inc> & Co"),
    ],
    edges: [
      edge("e1", "d", "i", "resolves_to"),
      edge("e2", "i", "a", "announced_by", "corroborated"),
      edge("e3", "d", "o", "controlled_by", "inferred", 0.3),
    ],
    truncated: false,
  };
}

describe("modelo del mapa", () => {
  it("conserva las posiciones conocidas y coloca solo los nodos nuevos", () => {
    const first = buildGraph({ ...data(), nodes: data().nodes.slice(0, 2), edges: [] });
    const before = positionsOf(first);
    const second = buildGraph(data(), before);
    expect(second.getNodeAttribute("d", "x")).toBe(before.d?.[0]);
    expect(second.getNodeAttribute("i", "y")).toBe(before.i?.[1]);
    expect(second.getNodeAttribute("a", "fixed")).toBe(false);
  });

  it("conserva varias relaciones entre las mismas dos entidades", () => {
    const parallel = data();
    parallel.edges.push(edge("e4", "d", "i", "has_mx"));
    const graph = buildGraph(parallel);
    expect(graph.size).toBe(4);
    expect(visibleElements(graph, DEFAULT_FILTERS).edges.size).toBe(4);
  });

  it("calcula vecindades y rutas sin tener en cuenta la dirección", () => {
    const graph = buildGraph(data());
    expect([...neighborhood(graph, "a", 1)].sort()).toEqual(["a", "i"]);
    expect(neighborhood(graph, "a", 2).has("d")).toBe(true);
    expect(shortestPath(graph, "a", "o")).toEqual({
      nodes: ["a", "i", "d", "o"],
      edges: ["e2", "e1", "e3"],
    });
    expect(shortestPath(graph, "a", "o", (n) => n !== "d")).toBeNull();
  });

  it("filtra por tipo, estado y confianza, y oculta los nodos que se quedan sin relaciones", () => {
    const graph = buildGraph(data());
    const byStatus = visibleElements(graph, { ...DEFAULT_FILTERS, hiddenStatuses: ["inferred"] });
    expect(byStatus.edges.has("e3")).toBe(false);
    expect(byStatus.nodes.has("o")).toBe(false);
    const byConfidence = visibleElements(graph, { ...DEFAULT_FILTERS, minConfidence: 0.5 });
    expect(byConfidence.edges.size).toBe(2);
    const byKind = visibleElements(graph, { ...DEFAULT_FILTERS, hiddenCategories: ["ip"] });
    expect([...byKind.nodes].sort()).toEqual(["d", "o"]);
    const focus = visibleElements(graph, { ...DEFAULT_FILTERS, focus: { node: "a", depth: 1 } });
    expect([...focus.nodes].sort()).toEqual(["a", "i"]);
  });

  it("exporta GraphML válido y JSON con procedencia", () => {
    const graph = buildGraph(data());
    const visible = visibleElements(graph, DEFAULT_FILTERS);
    const graphml = toGraphMl(graph, visible);
    expect(graphml).toContain("Example &lt;Inc&gt; &amp; Co");
    expect(graphml).toContain('<edge id="e3" source="d" target="o">');
    const parsed = new DOMParser().parseFromString(graphml, "application/xml");
    expect(parsed.getElementsByTagName("parsererror").length).toBe(0);
    const json = JSON.parse(toJson(graph, visible, { investigationId: "x" }));
    expect(json.edges.find((e: { id: string }) => e.id === "e3").ruleId).toBe(
      "domain.official_website",
    );
  });

  it("lee vistas guardadas incompletas o antiguas sin fallar", () => {
    expect(parseViewState("no es json")).toBeNull();
    const state = parseViewState('{"filters":{"minConfidence":7,"focus":{"node":"d"}}}');
    expect(state?.filters.minConfidence).toBe(1);
    expect(state?.filters.focus).toEqual({ node: "d", depth: 1 });
    expect(state?.filters.hiddenCategories).toEqual([]);
  });
});

beforeEach(() => {
  Object.assign(commands, mockCommands());
  commands.listInvestigations.mockReturnValue(ok([investigation]));
  commands.getGraph.mockReturnValue(ok(data()));
  commands.listGraphViews.mockReturnValue(ok([]));
  commands.listExpansions.mockReturnValue(
    ok([
      {
        module: "domain",
        steps: ["dns", "registration", "certificate_transparency"],
        blocked: null,
      },
      {
        module: "threat",
        steps: ["otx"],
        blocked: null,
      },
    ]),
  );
  commands.expandEntity.mockReturnValue(
    ok({ jobId: "j", runId: "r", target: "example.com", status: "ok", steps: [] }),
  );
  useUiStore.setState({
    language: "es",
    activeInvestigationId: investigation.id,
    selection: null,
    paletteOpen: false,
  });
});

afterEach(cleanup);

async function pick(user: ReturnType<typeof userEvent.setup>, label: string) {
  await user.type(screen.getByLabelText("Buscar en el mapa"), label.slice(0, 6));
  await user.click(await screen.findByRole("button", { name: label }));
}

describe("mapa interactivo", () => {
  it("investiga desde un nodo con los módulos que acepta su tipo", async () => {
    const user = userEvent.setup();
    await renderApp("/graph");
    expect(await screen.findByText("4 de 4 entidades · 3 de 3 relaciones")).toBeTruthy();
    await pick(user, "example.com");

    expect(await screen.findByText("Investigar desde aquí")).toBeTruthy();
    expect(commands.listExpansions).toHaveBeenCalledWith(investigation.id, "d");
    await user.click(await screen.findByRole("button", { name: "Lanzar Domain Intelligence" }));
    expect(commands.expandEntity).toHaveBeenCalledWith(
      investigation.id,
      "d",
      "domain",
      expect.anything(),
    );
  });

  it("filtra el mapa y calcula la ruta entre dos entidades", async () => {
    const user = userEvent.setup();
    await renderApp("/graph");
    await screen.findByText("4 de 4 entidades · 3 de 3 relaciones");

    await user.click(screen.getByRole("button", { name: "Filtros" }));
    await user.click(screen.getByRole("button", { name: "Inferida" }));
    expect(screen.getByText("3 de 4 entidades · 2 de 3 relaciones")).toBeTruthy();
    await user.click(screen.getByRole("button", { name: "Quitar filtros" }));

    await pick(user, "AS64500");
    await user.click(screen.getByRole("button", { name: "Ruta hasta…" }));
    await pick(user, "example.com");
    const route = (await screen.findByText("Ruta: 2 saltos")).closest("section");
    expect(within(route as HTMLElement).getByRole("button", { name: "192.0.2.1" })).toBeTruthy();
  });

  it("guarda la vista y exporta en GraphML", async () => {
    const user = userEvent.setup();
    commands.saveGraphView.mockImplementation((_id: string, name: string, state: string) =>
      ok({ id: "v1", name, state, createdAt: T, updatedAt: T }),
    );
    commands.exportGraph.mockReturnValue(ok("C:/tmp/mapa.graphml"));
    await renderApp("/graph");
    await screen.findByText("4 de 4 entidades · 3 de 3 relaciones");

    await user.click(screen.getByRole("button", { name: "Guardar vista" }));
    await user.type(screen.getByLabelText("Nombre de la vista"), "Infraestructura");
    await user.click(screen.getByRole("button", { name: "Guardar" }));
    expect(await screen.findByText("Vista «Infraestructura» guardada.")).toBeTruthy();
    const [, name, state] = commands.saveGraphView.mock.calls[0] as [string, string, string];
    expect(name).toBe("Infraestructura");
    const saved = JSON.parse(state);
    expect(Object.keys(saved.positions).sort()).toEqual(["a", "d", "i", "o"]);
    expect(saved.camera.ratio).toBe(1);

    await user.click(screen.getByRole("button", { name: "Exportar" }));
    await user.click(screen.getByRole("button", { name: "GraphML (Gephi, yEd…)" }));
    expect(await screen.findByText("Exportado a C:/tmp/mapa.graphml")).toBeTruthy();
    const [format, , content] = commands.exportGraph.mock.calls[0] ?? [];
    expect(format).toBe("graphml");
    expect(content).toContain("<graphml");
  });

  it("en la ventana independiente solo consulta: ni lanza módulos ni guarda vistas", async () => {
    const user = userEvent.setup();
    const { GraphPanel } = await import("./GraphPanel");
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <GraphPanel investigationId={investigation.id} readOnly />
      </QueryClientProvider>,
    );
    await screen.findByText("4 de 4 entidades · 3 de 3 relaciones");
    await pick(user, "example.com");
    expect(
      await screen.findByText("Para investigar desde el mapa, usa la ventana principal."),
    ).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Guardar vista" })).toBeNull();
    expect(commands.listExpansions).not.toHaveBeenCalled();
  });
});
