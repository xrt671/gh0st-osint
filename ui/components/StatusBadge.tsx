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
      className={`inline-flex items-center gap-1 rounded px-1.5 py-px text-[11px] ${
        status === "inferred"
          ? "border border-dashed border-text-muted/60 italic text-text-muted"
          : status === "corroborated"
            ? "border border-text-muted/60 text-text"
            : "border border-border text-text-muted"
      }`}
    >
      <Icon aria-hidden className="size-3" />
      {label}
      {pct != null && <span className="font-mono text-[10px] text-text-muted">{pct}%</span>}
    </span>
  );
}
