import type { ComponentPropsWithRef, ReactNode } from "react";

type Variant = "primary" | "secondary" | "ghost" | "danger";

const VARIANTS: Record<Variant, string> = {
  primary: "bg-accent text-text hover:bg-accent-hover disabled:hover:bg-accent",
  secondary:
    "border border-border bg-surface-2 text-text hover:border-text-muted/50 disabled:hover:border-border",
  ghost: "text-text-muted hover:bg-surface-2 hover:text-text",
  // Acción destructiva: se distingue por el contorno y el texto, no solo por el color.
  danger: "border border-accent-hover/60 text-text hover:bg-accent/30",
};

interface Props extends ComponentPropsWithRef<"button"> {
  variant?: Variant;
  icon?: ReactNode;
  size?: "sm" | "md";
}

export function Button({
  variant = "secondary",
  icon,
  size = "md",
  className = "",
  children,
  type = "button",
  ...rest
}: Props) {
  const sizing = size === "sm" ? "h-7 px-2 text-[12px]" : "h-8 px-3 text-[13px]";
  return (
    <button
      type={type}
      className={`inline-flex items-center gap-1.5 rounded font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${sizing} ${VARIANTS[variant]} ${className}`}
      {...rest}
    >
      {icon}
      {children}
    </button>
  );
}
