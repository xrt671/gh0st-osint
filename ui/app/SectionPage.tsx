import { ExternalLink } from "lucide-react";
import { useState } from "react";
import { Button } from "../components/Button";
import { useI18n } from "../i18n";
import { CATEGORY_CLASSES, SECTION_CATEGORY } from "../lib/categories";
import { openViewWindow } from "../lib/engine";
import type { Section } from "./sections";

/**
 * Página de una sección que todavía no está implementada. Indica las capacidades previstas; no
 * muestra datos de ejemplo.
 */
export function SectionPage({
  section,
  detached = false,
}: {
  section: Section;
  detached?: boolean;
}) {
  const { t, tl } = useI18n();

  return (
    <div className="mx-auto max-w-3xl px-10 py-10">
      <PageHeader section={section} />

      <section className="panel">
        <div className="flex items-center justify-between border-b border-border px-5 py-3">
          <h2 className="text-[13px] font-medium">{t("section.status")}</h2>
          <span className="rounded border border-border px-2 py-0.5 font-mono text-[11px] uppercase tracking-wide text-text-muted">
            {t("section.notImplemented")}
          </span>
        </div>
        {"plannedKey" in section && (
          <div className="px-5 py-4">
            <p className="mb-3 text-[13px] text-text-muted">{t("section.planned")}</p>
            <ul className="space-y-1.5">
              {tl(section.plannedKey).map((item) => (
                <li key={item} className="flex gap-2 text-[13px]">
                  <span aria-hidden className="mt-2 size-1 shrink-0 rounded-full bg-text-muted" />
                  {item}
                </li>
              ))}
            </ul>
          </div>
        )}
      </section>

      {section.id === "graph" && !detached && <DetachGraphButton />}
    </div>
  );
}

/** Cabecera común de las páginas de sección. */
export function PageHeader({ section, actions }: { section: Section; actions?: React.ReactNode }) {
  const { t } = useI18n();
  const Icon = section.icon;
  const category = SECTION_CATEGORY[section.id];
  const tone = category
    ? `${CATEGORY_CLASSES[category].border} ${CATEGORY_CLASSES[category].soft} ${CATEGORY_CLASSES[category].text}`
    : "border-accent/30 bg-accent/8 text-accent-ink";
  return (
    <header className="mb-8 flex items-start gap-4">
      <div
        className={`flex size-11 shrink-0 items-center justify-center rounded-md border ${tone}`}
      >
        <Icon aria-hidden className="size-5" strokeWidth={1.6} />
      </div>
      <div className="min-w-0 flex-1">
        <h1 className="text-[22px] leading-tight font-semibold">{section.label}</h1>
        <p className="mt-1 text-text-muted">{t(section.summaryKey)}</p>
      </div>
      {actions && <div className="flex shrink-0 gap-2">{actions}</div>}
    </header>
  );
}

function DetachGraphButton() {
  const { t } = useI18n();
  const [error, setError] = useState<string | null>(null);

  return (
    <div className="mt-6">
      <Button
        variant="primary"
        icon={<ExternalLink aria-hidden className="size-4" />}
        onClick={async () => setError(await openViewWindow("graph"))}
      >
        {t("section.openDetached")}
      </Button>
      {error && (
        <p role="alert" className="mt-2 text-[13px] text-text-muted">
          {error}
        </p>
      )}
    </div>
  );
}
