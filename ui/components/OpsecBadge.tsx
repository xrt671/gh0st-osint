import { ShieldHalf } from "lucide-react";
import { useI18n } from "../i18n";
import type { OpsecProfile } from "../lib/types";

export function OpsecBadge({ profile }: { profile: OpsecProfile }) {
  const { t } = useI18n();
  return (
    <span
      title={t(`opsec.${profile}.description`)}
      className="inline-flex items-center gap-1 rounded border border-border px-1.5 py-px font-mono text-[11px] uppercase tracking-wide text-text-muted"
    >
      <ShieldHalf aria-hidden className="size-3" />
      {t(`opsec.${profile}`)}
    </span>
  );
}
