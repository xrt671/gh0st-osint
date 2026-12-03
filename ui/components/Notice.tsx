import { CircleAlert, CircleCheck, Info, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";

type Tone = "error" | "warning" | "success" | "info";

const ICONS = {
  error: CircleAlert,
  warning: TriangleAlert,
  success: CircleCheck,
  info: Info,
} as const;

/** Borde, fondo teñido e icono de cada tono (el icono y el texto llevan el significado). */
const TONES: Record<Tone, { box: string; icon: string }> = {
  error: { box: "border-danger/40 bg-danger/8", icon: "text-danger" },
  warning: { box: "border-warning/40 bg-warning/8", icon: "text-warning" },
  success: { box: "border-success/40 bg-success/8", icon: "text-success" },
  info: { box: "border-info/35 bg-info/6", icon: "text-info" },
};

/** Mensaje en línea. El tono se indica con icono y borde, no solo con color. */
export function Notice({
  tone,
  children,
  action,
}: {
  tone: Tone;
  children: ReactNode;
  action?: ReactNode;
}) {
  const Icon = ICONS[tone];
  const style = TONES[tone];
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={`flex items-start gap-2.5 rounded border px-3 py-2 text-[13px] ${style.box}`}
    >
      <Icon aria-hidden className={`mt-0.5 size-4 shrink-0 ${style.icon}`} />
      <div className="min-w-0 flex-1 break-words">{children}</div>
      {action}
    </div>
  );
}
