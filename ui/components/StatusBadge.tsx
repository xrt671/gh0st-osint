import {
  CheckCheck,
  Circle,
  CircleDashed,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
} from "lucide-react";
import { hasKey, useI18n } from "../i18n";

const ICONS = {
  observed: Circle,
  corroborated: CheckCheck,
  analyst_verified: ShieldCheck,
  inferred: CircleDashed,
  disputed: TriangleAlert,
  refuted: ShieldOff,
} as const;

/** Color de cada estado: neutro lo observado, verde lo corroborado, azul lo verificado, violeta
 * lo inferido, ámbar lo discutido, carmesí lo refutado. Icono y texto lo dicen igualmente. */
const TONES: Record<string, string> = {
  observed: "border-border text-text-muted",
  corroborated: "border-success/45 bg-success/8 text-success",
  analyst_verified: "border-info/45 bg-info/8 text-info",
  inferred: "border-dashed border-inferred/60 bg-inferred/6 italic text-inferred",
  disputed: "border-warning/45 bg-warning/8 text-warning",
  refuted: "border-danger/45 bg-danger/8 text-danger",
};

/**
 * Estado de una relación. Hechos e inferencias se distinguen por icono, texto y estilo del
 * borde (discontinuo para inferencias), nunca solo por color.
 */
export function StatusBadge({
  status,
  confidence,
}: {
  status: string | null;
  confidence?: number | null;
}) {
  const { t } = useI18n();
  if (!status) {
    return <span className="text-[12px] text-text-muted">{t("domain.literal")}</span>;
  }
  const Icon = ICONS[status as keyof typeof ICONS] ?? Circle;
  const labelKey = `status.${status}`;
  const label = hasKey(labelKey) ? t(labelKey) : status;
  const hintKey = `status.${status}.hint`;
  const hint = hasKey(hintKey) ? t(hintKey) : "";
  const pct = confidence != null ? Math.round(confidence * 100) : null;
  return (
    <span
      title={[hint, pct != null ? t("confidence", { value: `${pct}%` }) : ""]
        .filter(Boolean)
        .join("\n")}
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-px text-[11px] ${
        TONES[status] ?? TONES.observed
      }`}
    >
      <Icon aria-hidden className="size-3" />
      {label}
      {pct != null && <span className="font-mono text-[10px] opacity-80">{pct}%</span>}
    </span>
  );
}
