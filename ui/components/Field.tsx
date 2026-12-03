import { type ReactNode, useEffect, useId, useRef } from "react";
import { useI18n } from "../i18n";

interface BaseProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
  maxLength: number;
  error?: string | null;
  hint?: ReactNode;
  placeholder?: string;
  optional?: boolean;
  autoFocus?: boolean;
}

const INPUT =
  "w-full rounded border bg-field px-3 text-[13px] text-text outline-none transition-colors placeholder:text-text-muted/70 focus:border-text-muted focus:ring-2 focus:ring-text-muted/15";

function Frame({
  id,
  label,
  optional,
  error,
  hint,
  count,
  maxLength,
  children,
}: {
  id: string;
  label: string;
  optional: boolean | undefined;
  error: string | null | undefined;
  hint: ReactNode;
  count: number;
  maxLength: number;
  children: ReactNode;
}) {
  const { t } = useI18n();
  return (
    <div className="space-y-1.5">
      <div className="flex items-baseline justify-between">
        <label htmlFor={id} className="text-[13px] font-medium">
          {label}
          {optional && (
            <span className="ml-1.5 font-normal text-text-muted">({t("common.optional")})</span>
          )}
        </label>
        <span className="font-mono text-[11px] text-text-muted">
          {t("common.charCount", { count, max: maxLength })}
        </span>
      </div>
      {children}
      {error ? (
        <p id={`${id}-error`} role="alert" className="text-[12px] text-text">
          <span aria-hidden className="mr-1.5 text-danger">
            ●
          </span>
          {error}
        </p>
      ) : (
        hint && <p className="text-[12px] text-text-muted">{hint}</p>
      )}
    </div>
  );
}

export function TextField(props: BaseProps) {
  const id = useId();
  const input = useRef<HTMLInputElement>(null);
  // Foco inicial explícito (primer campo de un formulario o diálogo), no el atributo autoFocus.
  const focusOnMount = props.autoFocus;
  useEffect(() => {
    if (focusOnMount) input.current?.focus();
  }, [focusOnMount]);
  return (
    <Frame
      id={id}
      label={props.label}
      optional={props.optional}
      error={props.error}
      hint={props.hint}
      count={[...props.value].length}
      maxLength={props.maxLength}
    >
      <input
        id={id}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        maxLength={props.maxLength}
        placeholder={props.placeholder}
        ref={input}
        aria-invalid={Boolean(props.error)}
        aria-describedby={props.error ? `${id}-error` : undefined}
        className={`${INPUT} h-9 ${props.error ? "border-danger" : "border-border"}`}
      />
    </Frame>
  );
}

export function TextArea(props: BaseProps & { rows?: number }) {
  const id = useId();
  return (
    <Frame
      id={id}
      label={props.label}
      optional={props.optional}
      error={props.error}
      hint={props.hint}
      count={[...props.value].length}
      maxLength={props.maxLength}
    >
      <textarea
        id={id}
        value={props.value}
        onChange={(e) => props.onChange(e.target.value)}
        maxLength={props.maxLength}
        placeholder={props.placeholder}
        rows={props.rows ?? 4}
        aria-invalid={Boolean(props.error)}
        aria-describedby={props.error ? `${id}-error` : undefined}
        className={`${INPUT} resize-y py-2 leading-relaxed ${props.error ? "border-danger" : "border-border"}`}
      />
    </Frame>
  );
}
