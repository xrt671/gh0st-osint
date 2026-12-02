/** Comando ejecutable desde la paleta (Ctrl+K). */
export interface PaletteCommand {
  id: string;
  label: string;
  group: string;
  keywords?: readonly string[];
  shortcut?: string;
  run: () => void;
}

/** Minúsculas y sin diacríticos: "Configuración" coincide con "configuracion". */
export function normalize(text: string): string {
  return text
    .normalize("NFD")
    .replace(/\p{Diacritic}/gu, "")
    .toLowerCase();
}

/** Todas las palabras de la consulta deben aparecer en la etiqueta, el grupo o las keywords. */
export function filterCommands(
  commands: readonly PaletteCommand[],
  query: string,
): PaletteCommand[] {
  const terms = normalize(query).split(/\s+/).filter(Boolean);
  if (terms.length === 0) return [...commands];
  return commands.filter((command) => {
    const haystack = normalize(
      [command.label, command.group, ...(command.keywords ?? [])].join(" "),
    );
    return terms.every((term) => haystack.includes(term));
  });
}
