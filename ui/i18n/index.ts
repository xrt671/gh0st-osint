import { useCallback, useMemo } from "react";
import { useUiStore } from "../app/ui-store";
import { en } from "./en";
import { es } from "./es";

/**
 * Internacionalización sin dependencias. `es.ts` define las claves; cualquier otro idioma
 * debe declarar exactamente las mismas (lo comprueba el compilador de TypeScript).
 */
type Source = typeof es;

export type Messages = {
  [K in keyof Source]: Source[K] extends string ? string : readonly string[];
};

import type { Language } from "./languages";

export { DEFAULT_LANGUAGE, LANGUAGES, type Language } from "./languages";

type StringKey = { [K in keyof Source]: Source[K] extends string ? K : never }[keyof Source];
type ListKey = { [K in keyof Source]: Source[K] extends string ? never : K }[keyof Source];
export type MessageKey = StringKey;

const DICTIONARIES: Record<Language, Messages> = { es, en };

export type Params = Record<string, string | number>;

export function translate(lang: Language, key: StringKey, params?: Params): string {
  const template = DICTIONARIES[lang][key] as string;
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (match, name: string) =>
    name in params ? String(params[name]) : match,
  );
}

export function translateList(lang: Language, key: ListKey): readonly string[] {
  return DICTIONARIES[lang][key] as readonly string[];
}

/** Comprueba en tiempo de ejecución si una clave dinámica existe (p. ej. códigos del motor). */
export function hasKey(key: string): key is StringKey {
  return key in es && typeof es[key as keyof Source] === "string";
}

export interface I18n {
  lang: Language;
  t: (key: StringKey, params?: Params) => string;
  tl: (key: ListKey) => readonly string[];
  formatDateTime: (iso: string | null | undefined) => string;
  formatBytes: (bytes: number | null) => string;
  formatNumber: (value: number) => string;
}

export function useI18n(): I18n {
  const lang = useUiStore((s) => s.language);
  const t = useCallback((key: StringKey, params?: Params) => translate(lang, key, params), [lang]);
  const tl = useCallback((key: ListKey) => translateList(lang, key), [lang]);

  return useMemo(() => {
    const dateFormat = new Intl.DateTimeFormat(lang, { dateStyle: "medium", timeStyle: "short" });
    const numberFormat = new Intl.NumberFormat(lang, { maximumFractionDigits: 1 });
    const integerFormat = new Intl.NumberFormat(lang, { maximumFractionDigits: 0 });
    return {
      lang,
      t,
      tl,
      formatDateTime: (iso) => {
        if (!iso) return translate(lang, "common.never");
        const date = new Date(iso);
        return Number.isNaN(date.getTime()) ? iso : dateFormat.format(date);
      },
      formatBytes: (bytes) => {
        if (bytes === null) return "—";
        const units = ["B", "KB", "MB", "GB"];
        let value = bytes;
        let unit = 0;
        while (value >= 1024 && unit < units.length - 1) {
          value /= 1024;
          unit += 1;
        }
        return `${numberFormat.format(value)} ${units[unit]}`;
      },
      formatNumber: (value) => integerFormat.format(value),
    };
  }, [lang, t, tl]);
}

/** Prefijos de los textos que usan las plantillas de informe (ver `ghost-report`). */
const REPORT_PREFIXES = [
  "report.",
  "kind.",
  "status.",
  "relationship.",
  "predicate.",
  "rule.",
  "threat.verdict.",
  "domain.class.",
  "domain.status.",
  "opsec.",
];

/**
 * Textos de un idioma que necesita el informe. La interfaz es la única fuente de traducciones:
 * el motor los recibe con la petición.
 */
export function reportLabels(lang: Language): Record<string, string> {
  const labels: Record<string, string> = {};
  for (const [key, value] of Object.entries(DICTIONARIES[lang])) {
    if (typeof value === "string" && REPORT_PREFIXES.some((p) => key.startsWith(p))) {
      labels[key] = value;
    }
  }
  return labels;
}
