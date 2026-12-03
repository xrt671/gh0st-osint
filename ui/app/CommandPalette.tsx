import { Search } from "lucide-react";
import { type KeyboardEvent, useEffect, useId, useMemo, useRef, useState } from "react";
import { Kbd } from "../components/Kbd";
import { useI18n } from "../i18n";
import { filterCommands, type PaletteCommand } from "./commands";

interface Props {
  commands: readonly PaletteCommand[];
  onClose: () => void;
}

/**
 * Paleta de comandos modal. Teclado: ↑/↓ para moverse, Enter para ejecutar, Esc para cerrar.
 * El foco permanece en el campo de búsqueda mientras está abierta.
 */
export function CommandPalette({ commands, onClose }: Props) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const listId = useId();
  const results = useMemo(() => filterCommands(commands, query), [commands, query]);

  useEffect(() => {
    inputRef.current?.focus();
  }, []);

  const run = (command: PaletteCommand | undefined) => {
    if (!command) return;
    onClose();
    command.run();
  };

  const onKeyDown = (event: KeyboardEvent<HTMLElement>) => {
    switch (event.key) {
      case "ArrowDown":
        event.preventDefault();
        setActive((i) => (results.length === 0 ? 0 : (i + 1) % results.length));
        break;
      case "ArrowUp":
        event.preventDefault();
        setActive((i) => (results.length === 0 ? 0 : (i - 1 + results.length) % results.length));
        break;
      case "Enter":
        event.preventDefault();
        run(results[active]);
        break;
      case "Escape":
        event.preventDefault();
        onClose();
        break;
      case "Tab":
        event.preventDefault();
        break;
    }
  };

  const activeId = results[active] ? `${listId}-${results[active].id}` : undefined;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center bg-overlay backdrop-blur-[2px] pt-[14vh]">
      <button
        type="button"
        aria-label={t("palette.close")}
        tabIndex={-1}
        className="absolute inset-0 cursor-default"
        onClick={onClose}
      />
      <div
        role="dialog"
        aria-modal="true"
        aria-label={t("palette.label")}
        className="relative w-[560px] overflow-hidden rounded-md border border-border bg-surface-1 shadow-dialog"
      >
        <div className="flex items-center gap-2 border-b border-border px-3">
          <Search aria-hidden className="size-4 text-text-muted" />
          <input
            ref={inputRef}
            role="combobox"
            aria-expanded="true"
            aria-controls={listId}
            aria-activedescendant={activeId}
            aria-label={t("palette.input")}
            placeholder={t("palette.placeholder")}
            value={query}
            onChange={(event) => {
              setQuery(event.target.value);
              setActive(0);
            }}
            onKeyDown={onKeyDown}
            className="h-11 flex-1 bg-transparent text-sm outline-none placeholder:text-text-muted"
          />
          <Kbd>Esc</Kbd>
        </div>
        {/* Patrón combobox + listbox: el foco se queda en el input y la opción activa se
            anuncia con aria-activedescendant, por eso las opciones no son enfocables. */}
        <div id={listId} role="listbox" className="max-h-[360px] overflow-y-auto p-1">
          {results.length === 0 && (
            <p className="px-3 py-6 text-center text-text-muted">{t("palette.empty")}</p>
          )}
          {results.map((command, index) => (
            <div
              key={command.id}
              id={`${listId}-${command.id}`}
              role="option"
              tabIndex={-1}
              aria-selected={index === active}
              onMouseMove={() => setActive(index)}
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => run(command)}
              onKeyDown={onKeyDown}
              className={`flex cursor-pointer items-center justify-between rounded px-3 py-2 ${
                index === active ? "bg-surface-2 text-text" : "text-text-muted"
              }`}
            >
              <span>
                <span className="mr-2 text-[11px] uppercase tracking-wider text-text-muted">
                  {command.group}
                </span>
                <span className="text-text">{command.label}</span>
              </span>
              {command.shortcut && <Kbd>{command.shortcut}</Kbd>}
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
