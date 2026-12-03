import { Check, Monitor, Moon, Sun } from "lucide-react";
import { THEME_PREFERENCES, type ThemePreference } from "../../app/theme";
import { useUiStore } from "../../app/ui-store";
import { useI18n } from "../../i18n";

const ICONS = { light: Sun, dark: Moon, system: Monitor } as const;

/** Selector de tema: claro, oscuro o el del sistema. El cambio es inmediato y se recuerda. */
export function ThemeSettings() {
  const { t } = useI18n();
  const theme = useUiStore((s) => s.theme);
  const setTheme = useUiStore((s) => s.setTheme);

  return (
    <fieldset className="px-5 py-4">
      <legend className="sr-only">{t("settings.theme")}</legend>
      <div className="mb-3">
        <p className="text-[13px] font-medium" aria-hidden>
          {t("settings.theme")}
        </p>
        <p className="mt-0.5 text-[12px] text-text-muted">{t("settings.themeHint")}</p>
      </div>
      <div className="grid grid-cols-3 gap-3">
        {THEME_PREFERENCES.map((option) => {
          const Icon = ICONS[option];
          const selected = theme === option;
          return (
            <label
              key={option}
              className={`group relative cursor-pointer rounded-md border p-2 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-accent-ink ${
                selected
                  ? "border-accent bg-accent/5 ring-1 ring-accent"
                  : "border-border hover:border-border-strong"
              }`}
            >
              <input
                type="radio"
                name="theme"
                value={option}
                checked={selected}
                onChange={() => setTheme(option)}
                className="sr-only"
              />
              <ThemePreview option={option} />
              <span className="mt-2 flex items-center gap-1.5 px-0.5 text-[13px] font-medium">
                <Icon aria-hidden className="size-3.5 text-text-muted" />
                {t(`settings.theme.${option}`)}
                {selected && <Check aria-hidden className="ml-auto size-3.5 text-accent-ink" />}
              </span>
              <span className="block px-0.5 text-[11px] leading-snug text-text-muted">
                {t(`settings.theme.${option}.hint`)}
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

/** Miniatura de la interfaz pintada con los tokens reales del tema (sin colores propios). */
function ThemePreview({ option }: { option: ThemePreference }) {
  if (option === "system") {
    return (
      <div aria-hidden className="relative h-20 overflow-hidden rounded border border-border">
        <div className="absolute inset-0 [clip-path:polygon(0_0,100%_0,0_100%)]">
          <Miniature theme="light" />
        </div>
        <div className="absolute inset-0 [clip-path:polygon(100%_0,100%_100%,0_100%)]">
          <Miniature theme="dark" />
        </div>
      </div>
    );
  }
  return (
    <div aria-hidden className="h-20 overflow-hidden rounded border border-border">
      <Miniature theme={option} />
    </div>
  );
}

function Miniature({ theme }: { theme: "light" | "dark" }) {
  return (
    <div data-theme={theme} className="flex h-full bg-bg">
      <div className="flex w-1/4 flex-col gap-1 border-r border-border bg-surface-1 p-1.5">
        <span className="mb-0.5 size-1.5 rounded-full bg-accent" />
        <span className="h-1 w-full rounded-sm bg-surface-3" />
        <span className="h-1 w-3/4 rounded-sm bg-surface-3" />
        <span className="h-1 w-5/6 rounded-sm bg-surface-3" />
      </div>
      <div className="flex flex-1 flex-col gap-1.5 p-2">
        <span className="h-1.5 w-1/2 rounded-sm bg-text/70" />
        <div className="flex gap-1">
          <span className="h-5 flex-1 rounded-sm border border-border bg-surface-1" />
          <span className="h-5 flex-1 rounded-sm border border-border bg-surface-1" />
        </div>
        <div className="flex h-1.5 gap-px overflow-hidden rounded-sm">
          <span className="flex-[3] bg-cat-domain" />
          <span className="flex-[2] bg-cat-certificate" />
          <span className="flex-[2] bg-cat-email" />
          <span className="flex-1 bg-cat-organization" />
          <span className="flex-[2] bg-cat-ip" />
          <span className="flex-1 bg-cat-threat" />
        </div>
        <span className="mt-auto h-2.5 w-8 self-end rounded-sm bg-accent" />
      </div>
    </div>
  );
}
