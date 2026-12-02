#!/usr/bin/env node
// Genera THIRD-PARTY-NOTICES.txt: avisos y licencias de todo lo que se distribuye con GH0ST.
//
// - Fuentes embebidas (SIL OFL 1.1): las de Typst para los PDF (typst-assets) y las de la
//   interfaz (Inter, JetBrains Mono).
// - Crates de Rust que entran en el binario (dependencias normales y de compilación de
//   ghost-app, para cualquier plataforma), con los textos de licencia de cada crate.
// - Paquetes npm de producción, que acaban en el bundle de la interfaz.
//
// Uso: node scripts/third-party-notices.mjs [--check]
//   --check: falla si el archivo versionado no coincide con el generado (CI).

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "src-tauri", "resources", "THIRD-PARTY-NOTICES.txt");
const LICENSE_FILE = /^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE)([-._].*)?$/i;
const RULE = "=".repeat(80);

const metadata = JSON.parse(
  execFileSync("cargo", ["metadata", "--format-version", "1", "--locked"], {
    cwd: ROOT,
    encoding: "utf8",
    maxBuffer: 256 * 1024 * 1024,
  }),
);

// --- Crates: cierre de dependencias normales y de compilación desde ghost-app ---------------
const byId = new Map(metadata.packages.map((p) => [p.id, p]));
const nodes = new Map(metadata.resolve.nodes.map((n) => [n.id, n]));
const app = metadata.packages.find((p) => p.name === "ghost-app");
const seen = new Set([app.id]);
const queue = [app.id];
while (queue.length > 0) {
  const node = nodes.get(queue.pop());
  for (const dep of node?.deps ?? []) {
    const shipped = dep.dep_kinds.some((k) => k.kind === null || k.kind === "build");
    if (shipped && !seen.has(dep.pkg)) {
      seen.add(dep.pkg);
      queue.push(dep.pkg);
    }
  }
}
const crates = [...seen]
  .map((id) => byId.get(id))
  .filter((p) => p.source !== null) // los crates del propio workspace no son de terceros
  .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));

function licenseTexts(dir) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => LICENSE_FILE.test(f))
    .sort()
    .map((f) => readFileSync(join(dir, f), "utf8").replace(/\r\n/g, "\n").trim());
}

// --- npm: paquetes de producción del lockfile ----------------------------------------------
const lock = JSON.parse(readFileSync(join(ROOT, "package-lock.json"), "utf8"));
const npm = Object.entries(lock.packages)
  .filter(([path, p]) => path.startsWith("node_modules/") && !p.dev && !p.optional)
  .map(([path, p]) => ({
    name: path.slice(path.lastIndexOf("node_modules/") + "node_modules/".length),
    version: p.version,
    license: p.license ?? "desconocida",
    dir: join(ROOT, path),
  }))
  .sort((a, b) => a.name.localeCompare(b.name));

// --- Agrupar textos idénticos para no repetirlos --------------------------------------------
const texts = new Map(); // hash -> { text, users: [] }
function addText(text, user) {
  const hash = createHash("sha256").update(text).digest("hex");
  if (!texts.has(hash)) texts.set(hash, { text, users: [] });
  texts.get(hash).users.push(user);
}

const missing = [];
for (const c of crates) {
  const found = licenseTexts(dirname(c.manifest_path));
  if (found.length === 0) missing.push(`${c.name} ${c.version} (${c.license ?? "sin licencia"})`);
  for (const text of found) addText(text, `${c.name} ${c.version}`);
}
for (const p of npm) {
  const found = licenseTexts(p.dir);
  if (found.length === 0) missing.push(`${p.name} ${p.version} (${p.license})`);
  for (const text of found) addText(text, `${p.name} ${p.version}`);
}

// --- Fuentes --------------------------------------------------------------------------------
const typstAssets = crates.find((c) => c.name === "typst-assets");
const fonts = [
  ["PDF report fonts (typst-assets)", join(dirname(typstAssets.manifest_path), "NOTICE")],
  ["Inter", join(ROOT, "node_modules/@fontsource-variable/inter/LICENSE")],
  ["JetBrains Mono", join(ROOT, "node_modules/@fontsource-variable/jetbrains-mono/LICENSE")],
];

const out = [];
out.push(
  "GH0ST — third-party notices",
  "",
  "GH0ST includes third-party software and fonts. This file collects their copyright notices and",
  "licenses. Generated with `node scripts/third-party-notices.mjs`.",
  "",
  RULE,
  "1. FONTS (SIL Open Font License 1.1)",
  RULE,
  "",
);
for (const [title, path] of fonts) {
  out.push(`--- ${title} ---`, "", readFileSync(path, "utf8").replace(/\r\n/g, "\n").trim(), "");
}

out.push(
  RULE,
  `2. COMPONENTS (${crates.length} Rust crates, ${npm.length} npm packages)`,
  RULE,
  "",
);
for (const c of crates) out.push(`${c.name} ${c.version} — ${c.license ?? "?"}`);
for (const p of npm) out.push(`${p.name} ${p.version} — ${p.license} (npm)`);
out.push("");

out.push(RULE, "3. TEXTOS DE LICENCIA", RULE, "");
for (const { text, users } of [...texts.values()].sort((a, b) =>
  a.users[0].localeCompare(b.users[0]),
)) {
  out.push(`--- ${users.join(", ")} ---`, "", text, "");
}
if (missing.length > 0) {
  out.push(
    RULE,
    "Components without their own license file (governed by the SPDX license shown):",
    ...missing,
    "",
  );
}

const generated = `${out.join("\n").trimEnd()}\n`;
if (process.argv.includes("--check")) {
  const current = existsSync(OUT) ? readFileSync(OUT, "utf8") : "";
  if (current !== generated) {
    console.error("THIRD-PARTY-NOTICES.txt is out of date: run npm run notices");
    process.exit(1);
  }
  console.log("THIRD-PARTY-NOTICES.txt is up to date");
} else {
  writeFileSync(OUT, generated);
  console.log(
    `${OUT}: ${crates.length} crates, ${npm.length} npm packages, ${texts.size} texts, ${missing.length} without a file`,
  );
}
