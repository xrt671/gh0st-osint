import {
  createHashHistory,
  createRootRoute,
  createRoute,
  createRouter,
  lazyRouteComponent,
  type RouterHistory,
} from "@tanstack/react-router";
import { useI18n } from "../i18n";
import { AppShell } from "./layout/AppShell";
import { SectionPage } from "./SectionPage";
import { SECTIONS } from "./sections";

/**
 * Secciones implementadas. Cada página se carga al visitarla por primera vez: el arranque solo
 * descarga el armazón (las bibliotecas del grafo o de los informes no se cargan hasta usarlas).
 */
const PAGES = {
  dashboard: lazyRouteComponent(
    () => import("../features/dashboard/DashboardPage"),
    "DashboardPage",
  ),
  "new-investigation": lazyRouteComponent(
    () => import("../features/investigations/NewInvestigationPage"),
    "NewInvestigationPage",
  ),
  investigations: lazyRouteComponent(
    () => import("../features/investigations/InvestigationsPage"),
    "InvestigationsPage",
  ),
  domain: lazyRouteComponent(() => import("../features/domain/DomainPage"), "DomainPage"),
  ip: lazyRouteComponent(() => import("../features/ip/IpPage"), "IpPage"),
  certificate: lazyRouteComponent(
    () => import("../features/certificate/CertificatePage"),
    "CertificatePage",
  ),
  email: lazyRouteComponent(() => import("../features/email/EmailPage"), "EmailPage"),
  metadata: lazyRouteComponent(() => import("../features/metadata/MetadataPage"), "MetadataPage"),
  organization: lazyRouteComponent(
    () => import("../features/organization/OrganizationPage"),
    "OrganizationPage",
  ),
  threat: lazyRouteComponent(() => import("../features/threat/ThreatPage"), "ThreatPage"),
  graph: lazyRouteComponent(() => import("../features/graph/GraphPage"), "GraphPage"),
  reports: lazyRouteComponent(() => import("../features/reports/ReportsPage"), "ReportsPage"),
  settings: lazyRouteComponent(() => import("../features/settings/SettingsPage"), "SettingsPage"),
} satisfies Partial<Record<(typeof SECTIONS)[number]["id"], unknown>>;

function NotFound() {
  const { t } = useI18n();
  return <p className="p-10 text-text-muted">{t("shell.notFound")}</p>;
}

const rootRoute = createRootRoute({ component: AppShell, notFoundComponent: NotFound });

const sectionRoutes = SECTIONS.map((section) =>
  createRoute({
    getParentRoute: () => rootRoute,
    path: section.path,
    component:
      section.id in PAGES
        ? PAGES[section.id as keyof typeof PAGES]
        : () => <SectionPage section={section} />,
  }),
);

const investigationRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: "/investigations/$investigationId",
  component: lazyRouteComponent(
    () => import("../features/investigations/InvestigationDetailPage"),
    "InvestigationDetailPage",
  ),
});

const routeTree = rootRoute.addChildren([...sectionRoutes, investigationRoute]);

/**
 * Historial por hash: las ventanas de Tauri cargan siempre `index.html`, y el hash no depende
 * de que el servidor de assets resuelva rutas.
 */
export function createAppRouter(history: RouterHistory = createHashHistory()) {
  return createRouter({ routeTree, history });
}

declare module "@tanstack/react-router" {
  interface Register {
    router: ReturnType<typeof createAppRouter>;
  }
}
