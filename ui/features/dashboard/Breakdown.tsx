import { useState } from "react";
import { useI18n } from "../../i18n";

export interface Segment {
  id: string;
  label: string;
  count: number;
  /** Clase de fondo de Tailwind con el color de la serie (token del tema). */
  swatch: string;
}

/**
 * Reparto de un total en una barra segmentada con su leyenda, que hace también de tabla
 * (nombre, recuento y porcentaje): el color nunca es la única forma de leerla. Pasar el ratón
 * por un segmento o por su fila los resalta juntos y muestra el detalle.
 */
export function Breakdown({ segments, label }: { segments: Segment[]; label: string }) {
  const { t, formatNumber } = useI18n();
  const [hovered, setHovered] = useState<string | null>(null);
  const shown = segments.filter((s) => s.count > 0);
  const total = shown.reduce((sum, s) => sum + s.count, 0);
  const pct = (count: number) => (total ? Math.round((count / total) * 1000) / 10 : 0);
  const active = shown.find((s) => s.id === hovered) ?? null;

  return (
    <div>
      <div className="relative">
        <div
          role="img"
          aria-label={label}
          className="flex h-2.5 gap-[2px] overflow-hidden rounded"
          onMouseLeave={() => setHovered(null)}
        >
          {shown.map((segment) => (
            // biome-ignore lint/a11y/noStaticElementInteractions: resaltado solo con ratón; la tabla da los mismos datos.
            <span
              key={segment.id}
              onMouseEnter={() => setHovered(segment.id)}
              style={{ flexGrow: segment.count, flexBasis: 0, minWidth: 3 }}
              className={`${segment.swatch} transition-opacity ${
                hovered && hovered !== segment.id ? "opacity-35" : ""
              }`}
            />
          ))}
        </div>
        {active && (
          <div
            role="tooltip"
            className="pointer-events-none absolute -top-2 right-0 -translate-y-full rounded border border-border bg-surface-1 px-2.5 py-1.5 text-[12px] shadow-panel"
          >
            <span className="flex items-center gap-1.5">
              <span aria-hidden className={`size-2 rounded-sm ${active.swatch}`} />
              <span className="font-medium">{active.label}</span>
            </span>
            <span className="mt-0.5 block font-mono text-[11px] text-text-muted">
              {formatNumber(active.count)} · {pct(active.count)}%
            </span>
          </div>
        )}
      </div>

      <table className="mt-4 w-full text-[12px]">
        <caption className="sr-only">{label}</caption>
        <thead className="sr-only">
          <tr>
            <th scope="col">{t("dash.chart.category")}</th>
            <th scope="col">{t("dash.chart.count")}</th>
            <th scope="col">{t("dash.chart.share")}</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((segment) => (
            <tr
              key={segment.id}
              onMouseEnter={() => setHovered(segment.id)}
              onMouseLeave={() => setHovered(null)}
              className={`transition-colors ${hovered === segment.id ? "bg-surface-2" : ""}`}
            >
              <th scope="row" className="py-1 pl-1 text-left font-normal">
                <span className="flex items-center gap-2">
                  <span aria-hidden className={`size-2.5 shrink-0 rounded-sm ${segment.swatch}`} />
                  {segment.label}
                </span>
              </th>
              <td className="py-1 text-right font-mono tabular-nums">
                {formatNumber(segment.count)}
              </td>
              <td className="w-16 py-1 pr-1 text-right font-mono text-text-muted tabular-nums">
                {pct(segment.count)}%
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
