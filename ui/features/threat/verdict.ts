import type { FactView } from "../../lib/types";
import { qualifier } from "../domain/DomainResults";

/** Veredictos normalizados del motor, del más grave al menos grave. */
export const VERDICTS = ["malicious", "suspicious", "low", "benign", "no_reports"] as const;
export type Verdict = (typeof VERDICTS)[number];

function isVerdict(value: string): value is Verdict {
  return (VERDICTS as readonly string[]).includes(value);
}

/** El más grave de una lista (o `null` si no hay ninguno). */
export function worstVerdict(values: readonly string[]): Verdict | null {
  let worst: Verdict | null = null;
  for (const value of values) {
    if (!isVerdict(value)) continue;
    if (worst === null || VERDICTS.indexOf(value) < VERDICTS.indexOf(worst)) worst = value;
  }
  return worst;
}

export interface SourceVerdict {
  source: string;
  verdict: Verdict;
  /** Motivo, solo si el hecho procede únicamente de esta fuente (si no, es ambiguo). */
  reason: string | null;
  lastSeen: string;
}

/**
 * Veredicto más reciente de cada fuente. Los hechos agrupan observaciones con el mismo valor,
 * así que una fuente puede aparecer en varios: gana el visto más tarde.
 */
export function latestBySource(facts: readonly FactView[]): SourceVerdict[] {
  const latest = new Map<string, SourceVerdict>();
  for (const fact of facts) {
    if (fact.predicate !== "threat.verdict" || !isVerdict(fact.value)) continue;
    const reason = qualifier(fact.qualifiers, "reason");
    for (const source of fact.sources) {
      const current = latest.get(source);
      if (current && current.lastSeen >= fact.lastSeen) continue;
      latest.set(source, {
        source,
        verdict: fact.value,
        reason: fact.sources.length === 1 && typeof reason === "string" ? reason : null,
        lastSeen: fact.lastSeen,
      });
    }
  }
  return [...latest.values()].sort(
    (a, b) =>
      VERDICTS.indexOf(a.verdict) - VERDICTS.indexOf(b.verdict) || a.source.localeCompare(b.source),
  );
}

/** URL desactivada para mostrarla sin que se pueda abrir por error (`hxxp://evil[.]com/x`). */
export function defang(url: string): string {
  return url.replace(/^http/i, "hxxp").replace(/\./g, "[.]");
}

/** Clases de la insignia de un veredicto. */
export const VERDICT_STYLE: Record<Verdict, string> = {
  malicious: "border-accent-hover bg-accent/25 text-text",
  suspicious: "border-[#a6875f] text-text",
  low: "border-border text-text",
  benign: "border-[#6f9a8f]/70 text-text-muted",
  no_reports: "border-border text-text-muted",
};
