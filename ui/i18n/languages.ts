// Sin importaciones: lo usan tanto el store de UI como el módulo de traducción, y así se evita
// una dependencia circular entre ambos.

export type Language = "es" | "en";
export const LANGUAGES: readonly Language[] = ["es", "en"];
export const DEFAULT_LANGUAGE: Language = "es";
