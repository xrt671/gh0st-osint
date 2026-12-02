// Informe de GH0ST (PDF). Los datos llegan como JSON: todos los valores son cadenas o
// números, nunca marcado de Typst.
#let doc = json("data.json")
#let m = doc.meta
#let d = doc.data
#let L = doc.labels
#let l(key, fallback) = L.at(key, default: fallback)

#let date(iso) = if iso == none { "—" } else if iso.len() >= 16 {
  iso.slice(0, 10) + " " + iso.slice(11, 16) + " UTC"
} else { iso }
#let pct(x) = str(int(calc.round(x * 100))) + " %"
// Palabras muy largas (claves DKIM, URL): se permite cortarlas en cualquier punto. El resto
// del texto queda intacto, para que se pueda buscar y copiar tal cual.
#let brk(s) = if s == none { "—" } else {
  s.split(" ").map(w => if w.len() > 32 { w.clusters().join("\u{200b}") } else { w }).join(" ")
}
#let mono(s) = text(font: "DejaVu Sans Mono", size: 7pt, brk(s))
#let hash(s) = text(font: "DejaVu Sans Mono", size: 6.5pt, if s == none { "—" } else { s })
#let muted(body) = text(fill: luma(95), body)

#let tlp = box(fill: black, inset: (x: 5pt, y: 2.5pt), text(
  font: "DejaVu Sans Mono",
  weight: "bold",
  size: 8pt,
  fill: rgb(m.classificationColor),
  m.classification,
))

#set document(title: m.title, author: if m.author != none { m.author } else { () })
#set text(font: "Libertinus Serif", size: 10pt, lang: m.language)
#set par(justify: false, leading: 0.6em)
#set heading(numbering: "1.")
#show heading.where(level: 1): it => {
  v(10pt)
  block(below: 8pt, stroke: (bottom: 1pt), inset: (bottom: 4pt), width: 100%, text(size: 14pt, it))
}
#show heading.where(level: 2): set text(size: 11pt)
#set page(
  paper: "a4",
  margin: (x: 2cm, top: 2.4cm, bottom: 2.2cm),
  header: context {
    if counter(page).get().first() > 1 {
      text(size: 8pt, fill: luma(110), m.title)
      h(1fr)
      tlp
    }
  },
  footer: context {
    text(size: 8pt, fill: luma(110), m.generator + " · " + date(m.generatedAt))
    h(1fr)
    text(size: 8pt, counter(page).display("1 / 1", both: true))
  },
)

#let grid-table(columns, header, rows) = table(
  columns: columns,
  stroke: (x, y) => (bottom: 0.4pt + luma(205)),
  inset: (x: 4pt, y: 4pt),
  fill: (x, y) => if y == 0 { luma(238) },
  table.header(..header.map(h => text(weight: "bold", size: 8.5pt, h))),
  ..rows.flatten().map(c => text(size: 8.5pt, c)),
)

// ── Portada ─────────────────────────────────────────────────────────────────────────────
#tlp
#v(6pt)
#text(size: 22pt, weight: "bold", m.title)
#v(2pt)
#muted(d.investigation.objective)
#v(10pt)
#table(
  columns: (auto, 1fr),
  stroke: none,
  inset: (x: 0pt, y: 3pt),
  column-gutter: 12pt,
  muted(l("report.investigation", "Investigación")), d.investigation.name,
  ..if m.author != none { (muted(l("report.author", "Autor")), m.author) } else { () },
  muted(l("report.generatedAt", "Generado")), date(m.generatedAt),
  muted(l("report.generatedBy", "Herramienta")), m.generator,
  muted(l("report.opsec", "Perfil OPSEC")),
  l("opsec." + d.investigation.opsecProfile, d.investigation.opsecProfile),
  muted(l("report.integrity", "Historial")),
  [#(if d.integrity.status == "valid" { l("report.integrity.valid", "Íntegro") } else { l("report.integrity.broken", "Alterado") }) · #d.integrity.entries \ #hash(d.integrity.lastHash)],
)
#if m.redacted { muted(l("report.redacted", "Las direcciones de correo se han ocultado parcialmente.")) }
#v(14pt)
#outline(title: l("report.toc", "Contenido"), depth: 1)
#pagebreak()

// ── Resumen ─────────────────────────────────────────────────────────────────────────────
= #l("report.section.summary", "Resumen ejecutivo")
#if m.conclusions != "" {
  block(fill: luma(245), stroke: (left: 2pt + rgb("#8e1f25")), inset: 10pt, width: 100%, m.conclusions)
} else {
  muted(l("report.conclusions.none", "El analista no ha añadido conclusiones."))
}
#v(6pt)
#grid(
  columns: (1fr, 1fr, 1fr, 1fr),
  gutter: 6pt,
  ..(
    (d.stats.entities, l("report.stats.entities", "Entidades")),
    (d.stats.relationships, l("report.stats.relationships", "Relaciones")),
    (d.stats.observations, l("report.stats.observations", "Observaciones")),
    (d.sources.len(), l("report.stats.sources", "Fuentes")),
  ).map(((n, label)) => block(stroke: 0.5pt + luma(200), inset: 8pt, width: 100%)[
    #text(size: 16pt, weight: "bold", str(n)) \ #text(size: 8.5pt, label)
  ]),
)
#grid-table(
  (1fr, auto),
  (l("report.col.kind", "Tipo"), l("report.col.count", "Número")),
  d.stats.entitiesByKind.map(c => (l("kind." + c.key, c.key), str(c.count))),
)

// ── Alcance ─────────────────────────────────────────────────────────────────────────────
= #l("report.section.scope", "Alcance y metodología")
#if d.investigation.description != "" [#d.investigation.description]

#l("report.methodology", "")

== #l("report.runs", "Ejecuciones")
#grid-table(
  (auto, auto, 1fr, auto),
  (l("report.col.date", "Fecha"), l("report.col.module", "Módulo"), l("report.col.input", "Entrada"), l("report.col.result", "Resultado")),
  d.runs.map(r => (date(r.startedAt), l("module." + r.module, r.module), mono(r.input), l("domain.status." + r.status, r.status))),
)

== #l("report.sources", "Fuentes consultadas")
#grid-table(
  (1fr, auto, auto, auto),
  (l("report.col.source", "Fuente"), l("report.col.class", "Clase"), l("report.col.reliability", "Fiabilidad"), l("report.col.observations", "Observaciones")),
  d.sources.map(s => (s.name, l("domain.class." + s.class, s.class), s.reliability, str(s.observations))),
)

// ── Entidades investigadas ──────────────────────────────────────────────────────────────
= #l("report.section.targets", "Entidades investigadas")
#if d.targets.len() == 0 { muted(l("report.empty", "Sin datos.")) }
#for t in d.targets {
  heading(level: 2, numbering: none)[#l("kind." + t.kind, t.kind): #t.value]
  block(muted(l("report.col.firstSeen", "Primera vez") + ": " + date(t.firstSeen) + " · " + l("report.col.lastSeen", "Última vez") + ": " + date(t.lastSeen)))
  if t.facts.len() > 0 {
    grid-table(
      (auto, 1fr, auto, auto),
      (l("report.col.fact", "Dato"), l("report.col.value", "Valor"), l("report.col.sources", "Fuentes"), l("report.col.lastSeen", "Última vez")),
      t.facts.map(f => (
        l("predicate." + f.predicate, f.predicate),
        brk(f.value),
        f.sources.join(", "),
        date(f.lastSeen) + if f.current { "" } else { " *" },
      )),
    )
    if t.facts.any(f => not f.current) {
      muted(text(size: 8pt, "* " + l("report.notCurrent", "no visto en la última consulta")))
    }
    if t.factsTruncated { muted(l("report.truncated.facts", "Se muestran los primeros 300 datos.")) }
  } else {
    muted(l("report.empty", "Sin datos."))
  }
}

// ── Relaciones ──────────────────────────────────────────────────────────────────────────
= #l("report.section.relationships", "Relaciones")
#muted(l("report.relationships.legend", ""))
#if d.relationships.len() > 0 {
  grid-table(
    (1.3fr, 1fr, 1.3fr, 0.9fr, 1.2fr),
    (l("report.col.from", "Origen"), l("report.col.relationship", "Relación"), l("report.col.to", "Destino"), l("report.col.status", "Estado"), l("report.col.basis", "Base")),
    d.relationships.map(r => (
      brk(r.from),
      l("relationship." + r.kind, r.kind),
      brk(r.to),
      l("status." + r.status, r.status) + " · " + pct(r.confidence),
      if r.ruleId != none { l("report.rule", "Regla") + ": " + l("rule." + r.ruleId + ".name", r.ruleId) } else { r.sources.join(", ") },
    )),
  )
  if d.truncated.relationships { muted(l("report.truncated.relationships", "Se muestran las 3000 relaciones de mayor confianza.")) }
} else {
  muted(l("report.empty", "Sin datos."))
}

// ── Amenazas ────────────────────────────────────────────────────────────────────────────
#if d.threats.len() > 0 [
  = #l("report.section.threats", "Reputación de indicadores")
  #muted(l("report.threats.note", ""))
  #grid-table(
    (1.2fr, 1fr, 0.8fr, 1.4fr, 0.9fr),
    (l("report.col.indicator", "Indicador"), l("report.col.source", "Fuente"), l("report.col.verdict", "Veredicto"), l("report.col.reason", "Motivo"), l("report.col.date", "Fecha")),
    d.threats.map(t => t.verdicts.enumerate().map(((i, v)) => (
      if i == 0 { brk(t.indicator) } else { "" },
      v.source,
      l("threat.verdict." + v.verdict, v.verdict),
      if v.reason != none { v.reason } else { "—" },
      date(v.seen),
    ))).flatten().chunks(5),
  )
]

// ── Decisiones ──────────────────────────────────────────────────────────────────────────
#if d.decisions.len() > 0 [
  = #l("report.section.decisions", "Decisiones del analista")
  #grid-table(
    (0.9fr, 2fr, 1fr, 1.2fr),
    (l("report.col.date", "Fecha"), l("report.col.relationship", "Relación"), l("report.col.change", "Cambio"), l("report.col.reason", "Motivo")),
    d.decisions.map(x => (
      date(x.ts),
      brk(x.subject) + " " + l("relationship." + x.kind, x.kind) + " " + brk(x.object),
      l("status." + x.fromStatus, x.fromStatus) + " → " + l("status." + x.toStatus, x.toStatus),
      if x.reason != none { x.reason } else { "—" },
    )),
  )
]

// ── Notas ───────────────────────────────────────────────────────────────────────────────
#if d.notes.len() > 0 [
  = #l("report.section.notes", "Notas del analista")
  #for n in d.notes {
    heading(level: 2, numbering: none, date(n.createdAt) + if n.target != none { " · " + n.target } else { "" })
    n.body
  }
]

// ── Limitaciones ────────────────────────────────────────────────────────────────────────
= #l("report.section.limitations", "Limitaciones")
#for i in range(1, 7) {
  let item = l("report.limitation." + str(i), "")
  if item != "" [- #item]
}
#if not d.options.includeBreaches and l("report.limitation.breaches", "") != "" [- #l("report.limitation.breaches", "")]
#if d.options.minConfidence > 0 [- #l("report.limitation.minConfidence", "") #pct(d.options.minConfidence)]

// ── Evidencias ──────────────────────────────────────────────────────────────────────────
#if d.evidence.len() > 0 [
  = #l("report.section.evidence", "Anexo: evidencias")
  #muted(l("report.evidence.note", ""))
  // El SHA-256 va en su propia fila, entero y sin cortes: se puede copiar y comparar.
  #table(
    columns: (auto, auto, 1fr),
    stroke: (x, y) => if calc.even(y) and y > 0 { (bottom: 0.4pt + luma(205)) } else { none },
    inset: (x: 4pt, y: 3pt),
    fill: (x, y) => if y == 0 { luma(238) },
    table.header(..(l("report.col.date", "Fecha"), l("report.col.source", "Fuente"), l("report.col.request", "Petición") + " / SHA-256").map(h => text(weight: "bold", size: 8.5pt, h))),
    ..d.evidence.map(e => (
      text(size: 8.5pt, date(e.fetchedAt)),
      text(size: 8.5pt, e.source),
      mono(e.request),
      table.cell(colspan: 3, hash(e.sha256)),
    )).flatten(),
  )
  #if d.truncated.evidence { muted(l("report.truncated.evidence", "Se muestran las 2000 primeras evidencias.")) }
]
