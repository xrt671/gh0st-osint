import { Link, useRouterState } from "@tanstack/react-router";
import { useI18n } from "../../i18n";
import { findSectionByPath, type Section, type SectionGroup, sectionsByGroup } from "../sections";
import { useUiStore } from "../ui-store";

const MAIN_GROUPS: SectionGroup[] = ["workspace", "collection", "analysis"];

export function Sidebar() {
  const { t } = useI18n();
  const collapsed = useUiStore((s) => s.sidebarCollapsed);
  const pathname = useRouterState({ select: (s) => s.location.pathname });
  const activeId = findSectionByPath(pathname)?.id;

  return (
    <nav
      aria-label={t("shell.nav")}
      className={`flex shrink-0 flex-col border-r border-border bg-surface-1 transition-[width] duration-150 ${
        collapsed ? "w-14" : "w-58"
      }`}
    >
      <div className="flex h-12 items-center gap-2 border-b border-border px-4">
        <span aria-hidden className="size-2 rounded-full bg-accent" />
        {!collapsed && (
          <span className="font-mono text-sm font-semibold tracking-[0.3em]">GH0ST</span>
        )}
      </div>

      <div className="flex-1 overflow-y-auto py-2">
        {MAIN_GROUPS.map((group) => (
          <div key={group} className="mb-3">
            {collapsed ? (
              <div className="mx-4 my-2 h-px bg-border" />
            ) : (
              <h2 className="px-4 pt-2 pb-1 text-[10px] font-medium uppercase tracking-[0.18em] text-text-muted">
                {t(`shell.group.${group}`)}
              </h2>
            )}
            <ul>
              {sectionsByGroup(group).map((section) => (
                <NavItem
                  key={section.id}
                  section={section}
                  collapsed={collapsed}
                  active={section.id === activeId}
                />
              ))}
            </ul>
          </div>
        ))}
      </div>

      <ul className="border-t border-border py-2">
        {sectionsByGroup("system").map((section) => (
          <NavItem
            key={section.id}
            section={section}
            collapsed={collapsed}
            active={section.id === activeId}
          />
        ))}
      </ul>
    </nav>
  );
}

function NavItem({
  section,
  collapsed,
  active,
}: {
  section: Section;
  collapsed: boolean;
  active: boolean;
}) {
  const Icon = section.icon;
  return (
    <li>
      <Link
        to={section.path}
        title={collapsed ? section.label : undefined}
        aria-current={active ? "page" : undefined}
        className={`relative flex h-8 items-center gap-3 px-4 text-[13px] hover:bg-surface-2 hover:text-text ${
          active
            ? "bg-surface-2 text-text before:absolute before:inset-y-1 before:left-0 before:w-0.5 before:bg-accent"
            : "text-text-muted"
        }`}
      >
        <Icon aria-hidden className="size-4 shrink-0" strokeWidth={1.75} />
        {collapsed ? <span className="sr-only">{section.label}</span> : section.label}
      </Link>
    </li>
  );
}
