import { type ReactNode, useEffect, useId, useRef } from "react";

interface Props {
  title: string;
  onClose: () => void;
  children: ReactNode;
  footer: ReactNode;
}

/** Diálogo modal: Esc cierra, el foco entra al abrir y vuelve al elemento previo al cerrar. */
export function Modal({ title, onClose, children, footer }: Props) {
  const titleId = useId();
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    const focusable = panel.current?.querySelector<HTMLElement>(
      "input, textarea, button:not([disabled])",
    );
    focusable?.focus();
    return () => previous?.focus();
  }, []);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-overlay backdrop-blur-[2px]">
      <div
        ref={panel}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        onKeyDown={(e) => {
          if (e.key === "Escape") {
            e.stopPropagation();
            onClose();
          }
        }}
        className="w-[480px] rounded-md border border-border bg-surface-1 shadow-dialog"
      >
        <h2 id={titleId} className="border-b border-border px-5 py-3 text-[14px] font-semibold">
          {title}
        </h2>
        <div className="space-y-4 px-5 py-4 text-[13px]">{children}</div>
        <div className="flex justify-end gap-2 rounded-b-md border-t border-border bg-surface-2/50 px-5 py-3">
          {footer}
        </div>
      </div>
    </div>
  );
}
