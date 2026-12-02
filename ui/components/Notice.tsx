import { CircleAlert, CircleCheck, Info } from "lucide-react";
import type { ReactNode } from "react";

type Tone = "error" | "success" | "info";

const ICONS = { error: CircleAlert, success: CircleCheck, info: Info } as const;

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
  return (
    <div
      role={tone === "error" ? "alert" : "status"}
      className={`flex items-start gap-2.5 rounded border px-3 py-2 text-[13px] ${
        tone === "error" ? "border-accent-hover/60 bg-accent/10" : "border-border bg-surface-1"
      }`}
    >
      <Icon
        aria-hidden
        className={`mt-0.5 size-4 shrink-0 ${tone === "error" ? "text-accent-hover" : "text-text-muted"}`}
      />
      <div className="min-w-0 flex-1 break-words">{children}</div>
      {action}
    </div>
  );
}
