import { describe, expect, it } from "vitest";
import { en } from "./en";
import { es } from "./es";
import { hasKey, translate, translateList } from "./index";

describe("i18n", () => {
  it("todos los idiomas tienen exactamente las mismas claves", () => {
    expect(Object.keys(en).sort()).toEqual(Object.keys(es).sort());
  });

  it("sustituye parámetros y deja intactos los que faltan", () => {
    expect(translate("es", "domain.progress.running", { source: "crt.sh" })).toBe(
      "Consultando crt.sh…",
    );
    expect(translate("en", "domain.progress.running")).toBe("Querying {source}…");
  });

  it("traduce listas", () => {
    expect(translateList("en", "section.metadata.planned")).toContain(
      "EXIF, author, software and dates",
    );
  });

  it("reconoce claves dinámicas existentes", () => {
    expect(hasKey("error.not_found")).toBe(true);
    expect(hasKey("error.desconocido")).toBe(false);
    expect(hasKey("section.domain.planned")).toBe(false);
  });
});
