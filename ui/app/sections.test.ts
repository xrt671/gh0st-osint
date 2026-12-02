import { describe, expect, it } from "vitest";
import { filterCommands, normalize, type PaletteCommand } from "./commands";
import { SECTIONS, sectionsByGroup } from "./sections";

describe("registro de secciones", () => {
  it("contiene las 13 secciones de la especificación, sin duplicados", () => {
    expect(SECTIONS).toHaveLength(13);
    expect(new Set(SECTIONS.map((s) => s.id)).size).toBe(13);
    expect(new Set(SECTIONS.map((s) => s.path)).size).toBe(13);
  });

  it("asigna cada sección a un grupo con contenido", () => {
    for (const group of ["workspace", "collection", "analysis", "system"] as const) {
      expect(sectionsByGroup(group).length).toBeGreaterThan(0);
    }
  });
});

describe("filtro de la paleta", () => {
  const command = (label: string, keywords: string[] = []): PaletteCommand => ({
    id: label,
    label,
    group: "Ir a",
    keywords,
    run: () => undefined,
  });
  const commands = [command("Settings", ["configuración"]), command("Domain Intelligence")];

  it("ignora mayúsculas y acentos", () => {
    expect(normalize("Configuración")).toBe("configuracion");
    expect(filterCommands(commands, "CONFIGURACION").map((c) => c.label)).toEqual(["Settings"]);
  });

  it("exige que coincidan todas las palabras", () => {
    expect(filterCommands(commands, "domain intel")).toHaveLength(1);
    expect(filterCommands(commands, "domain settings")).toHaveLength(0);
  });

  it("devuelve todos los comandos con una consulta vacía", () => {
    expect(filterCommands(commands, "  ")).toHaveLength(2);
  });
});
