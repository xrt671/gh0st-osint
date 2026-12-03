import { Link, useRouterState } from "@tanstack/react-router";
import { FolderClosed, FolderOpen, PanelLeft, PanelRight, Search } from "lucide-react";
import { Kbd } from "../../components/Kbd";
import { OpsecBadge } from "../../components/OpsecBadge";
import { useI18n } from "../../i18n";
import { useActiveInvestigation } from "../../lib/active";
import { findSectionByPath } from "../sections";
import { useUiStore } from "../ui-store";

export function TopBar() {
  const { t } = useI18n();
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const section = findSectionByPath(pathname);
  const { toggleSidebar, toggleInspector, setPaletteOpen, inspectorOpen } = useUiStore();
  const active = useActiveInvestigation();

  return (
    <header className="flex h-12 shrink-0 items-center gap-3 border-b border-border bg-surface-1 px-3">
      <IconButton label={t("shell.toggleSidebar")} onClick={toggleSidebar}>
        <PanelLeft className="size-4" />
      </IconButton>

      <span className="min-w-40 text-[13px] font-medium text-text">{section?.label ?? ""}</span>

      <button
        type="button"
        onClick={() => setPaletteOpen(true)}
        className="mx-auto flex h-8 w-[420px] min-w-0 items-center gap-2 rounded border border-border bg-field px-3 text-[13px] text-text-muted transition-colors hover:border-border-strong hover:text-text"
      >
        <Search aria-hidden className="size-3.5" />
        <span className="flex-1 truncate text-left">{t("shell.search")}</span>
        <Kbd>Ctrl K</Kbd>
      </button>

      {active ? (
        <Link
          to="/investigations/$investigationId"
          params={{ investigationId: active.id }}
          title={t("shell.activeInvestigation", { name: active.name })}
          className="flex max-w-56 items-center gap-1.5 truncate text-[12px] text-text hover:underline"
        >
          <FolderOpen aria-hidden className="size-3.5 shrink-0 text-accent-ink" />
          <span className="truncate">{active.name}</span>
        </Link>
      ) : (
        <span className="flex items-center gap-1.5 text-[12px] text-text-muted">
          <FolderClosed aria-hidden className="size-3.5" />
          {t("shell.noInvestigation")}
        </span>
      )}

      {active && (
        <span title={t("shell.opsecHint")}>
          <OpsecBadge profile={active.opsecProfile} />
        </span>
      )}

      <IconButton
        label={t("shell.toggleInspector")}
        onClick={toggleInspector}
        pressed={inspectorOpen}
      >
        <PanelRight className="size-4" />
      </IconButton>
    </header>
  );
}

function IconButton({
  label,
  onClick,
  pressed,
  children,
}: {
  label: string;
  onClick: () => void;
  pressed?: boolean;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      aria-pressed={pressed}
      title={label}
      onClick={onClick}
      className="flex size-8 shrink-0 items-center justify-center rounded text-text-muted transition-colors hover:bg-surface-2 hover:text-text aria-pressed:text-text"
    >
      {children}
    </button>
  );
}
