import { ShieldHalf } from "lucide-react";
import { useI18n } from "../i18n";
import type { OpsecProfile } from "../lib/types";

/** Del más cauto (verde) al que contacta con el objetivo (ámbar); el texto dice cuál es. */
const TONES: Record<OpsecProfile, string> = {
  strict: "border-success/45 bg-success/8 text-success",
  standard: "border-info/40 bg-info/6 text-info",
  active: "border-warning/50 bg-warning/8 text-warning",
};

export function OpsecBadge({ profile }: { profile: OpsecProfile }) {
  const { t } = useI18n();
  return (
    <span
      title={t(`opsec.${profile}.description`)}
      className={`inline-flex items-center gap-1 rounded border px-1.5 py-px font-mono text-[11px] uppercase tracking-wide ${TONES[profile]}`}
    >
      <ShieldHalf aria-hidden className="size-3" />
      {t(`opsec.${profile}`)}
    </span>
  );
}
