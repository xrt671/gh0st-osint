import { expect, type Page, test } from "@playwright/test";
import { calls, INVESTIGATION_ID, installTauriMock } from "./mock-tauri";

/** Errores de la página (excepciones y violaciones de CSP) durante la prueba. */
function watchErrors(page: Page): string[] {
  const errors: string[] = [];
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));
  page.on("console", (message) => {
    const text = message.text();
    if (message.type() === "error" && !text.includes("sin simulación")) errors.push(text);
  });
  return errors;
}

test("todas las secciones cargan sin errores ni violaciones de CSP", async ({ page }) => {
  const errors = watchErrors(page);
  await installTauriMock(page, { graphNodes: 40 });
  await page.goto("/");
  const nav = page.getByRole("navigation", { name: "Navegación principal" });
  await expect(nav.getByRole("link")).toHaveCount(13);

  for (const [link, heading] of [
    ["Domain Intelligence", "Domain Intelligence"],
    ["IP Intelligence", "IP Intelligence"],
    ["Email Intelligence", "Email Intelligence"],
    ["Certificate Intelligence", "Certificate Intelligence"],
    ["Metadata Analysis", "Metadata Analysis"],
    ["Organization Intelligence", "Organization Intelligence"],
    ["Threat Intelligence", "Threat Intelligence"],
    ["Relationship Graph", "Relationship Graph"],
    ["Reports", "Reports"],
    ["Settings", "Settings"],
    ["Investigations", "Investigations"],
  ] as const) {
    await nav.getByRole("link", { name: link, exact: true }).click();
    await expect(page.getByRole("heading", { name: heading, level: 1 })).toBeVisible();
  }
  expect(errors).toEqual([]);
});

test("la paleta de comandos navega con el teclado", async ({ page }) => {
  await installTauriMock(page);
  await page.goto("/");
  await expect(page.getByRole("navigation", { name: "Navegación principal" })).toBeVisible();
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: "Buscar comando o sección" }).fill("informe");
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "Reports", level: 1 })).toBeVisible();
  await expect(page).toHaveURL(/#\/reports$/);
});

test("el mapa dibuja un grafo grande con WebGL y lo coloca en un worker", async ({ page }) => {
  const errors = watchErrors(page);
  await installTauriMock(page, { graphNodes: 900 });
  await page.goto("/#/graph");
  await expect(page.getByText("900 de 900 entidades · 899 de 899 relaciones")).toBeVisible();
  // Disposición fuera del hilo de la interfaz: el aviso aparece y desaparece.
  await expect(page.getByRole("status").filter({ hasText: "Colocando 900 entidades" })).toBeHidden({
    timeout: 30_000,
  });
  // Sigma dibuja en canvas WebGL.
  const canvases = page.getByTestId("graph-canvas").locator("canvas");
  await expect(canvases.first()).toBeVisible();
  expect(await canvases.count()).toBeGreaterThan(0);

  // Buscar y seleccionar: el panel ofrece investigar desde el nodo.
  await page.getByLabel("Buscar en el mapa").fill("host1.ex");
  await page.getByRole("button", { name: "host1.example", exact: true }).click();
  await expect(page.getByText("Investigar desde aquí")).toBeVisible();
  await expect(page.getByRole("button", { name: "Lanzar Domain Intelligence" })).toBeVisible();

  // Filtrar por estado.
  await page.getByRole("button", { name: "Filtros" }).click();
  await page.getByRole("button", { name: "Inferida" }).click();
  await expect(page.getByText(/de 900 entidades · 771 de 899 relaciones/)).toBeVisible();
  expect(errors).toEqual([]);
});

test("el informe se pide con las opciones y los textos del idioma elegido", async ({ page }) => {
  await installTauriMock(page, { graphNodes: 10 });
  await page.goto("/#/reports");
  await expect(page.getByLabel("Título")).toHaveValue("Informe: ACME");
  await page.getByLabel("Clasificación (TLP)").selectOption("red");
  await page.getByLabel("Idioma del informe").selectOption("en");
  await page.getByLabel(/Conclusiones del analista/).fill("Sin hallazgos críticos.");
  await page.getByRole("button", { name: "Exportar PDF" }).click();
  await expect(page.getByText(/Informe guardado en C:\/informes\/acme\.pdf/)).toBeVisible();

  const exported = (await calls(page)).find((c) => c.cmd === "export_report");
  const args = exported?.args as {
    investigationId: string;
    request: {
      format: string;
      classification: string;
      language: string;
      labels: Record<string, string>;
    };
  };
  expect(args.investigationId).toBe(INVESTIGATION_ID);
  expect(args.request.format).toBe("pdf");
  expect(args.request.classification).toBe("red");
  expect(args.request.labels["report.section.summary"]).toBe("Executive summary");
});

test("el detalle de la investigación muestra sus pestañas", async ({ page }) => {
  const errors = watchErrors(page);
  await installTauriMock(page);
  await page.goto(`/#/investigations/${INVESTIGATION_ID}`);
  await expect(page.getByRole("heading", { name: "ACME", level: 1 })).toBeVisible();
  await page.getByRole("tab", { name: /Inferencias/ }).click();
  await expect(page.getByText(/Aún no hay inferencias/)).toBeVisible();
  await page.getByRole("tab", { name: /Actividad/ }).click();
  await page.getByRole("button", { name: "Verificar integridad" }).click();
  await expect(page.getByText(/Historial íntegro/)).toBeVisible();
  expect(errors).toEqual([]);
});

test("el tema se cambia al momento en Settings y se mantiene al volver a abrir", async ({
  page,
}) => {
  const errors = watchErrors(page);
  await installTauriMock(page);
  await page.goto("/#/settings");
  const html = page.locator("html");
  const background = () => page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  await expect(html).toHaveAttribute("data-theme", "dark");
  expect(await background()).toBe("rgb(11, 13, 16)");

  // Se pulsa la tarjeta, como hace el usuario (el radio está oculto visualmente).
  await page.getByText("Claro", { exact: true }).click();
  await expect(html).toHaveAttribute("data-theme", "light");
  await expect.poll(background).toBe("rgb(244, 245, 247)");
  const native = (await calls(page)).filter((c) => c.cmd === "set_appearance");
  expect(native.at(-1)?.args).toEqual({ theme: "light" });

  // Al volver a abrir, el primer pintado ya es claro (lo fija theme-init.js antes que React).
  await page.reload();
  const first = await page.evaluate(() => document.documentElement.dataset.theme);
  expect(first).toBe("light");
  await expect(page.getByRole("radio", { name: /Claro/ })).toBeChecked();
  expect(errors).toEqual([]);
});

test("el idioma se cambia en Settings y el motor lo recibe", async ({ page }) => {
  const errors = watchErrors(page);
  await installTauriMock(page);
  await page.goto("/#/settings");
  const initial = (await calls(page)).filter((c) => c.cmd === "set_language");
  expect(initial.at(-1)?.args).toEqual({ language: "es" });

  await page.getByLabel("Idioma de la interfaz").selectOption("en");
  await expect(page.getByLabel("Interface language")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  const native = (await calls(page)).filter((c) => c.cmd === "set_language");
  expect(native.at(-1)?.args).toEqual({ language: "en" });
  expect(errors).toEqual([]);
});
