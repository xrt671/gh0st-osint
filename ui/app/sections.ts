import {
  Building2,
  FilePlus2,
  FileSearch,
  FileText,
  FolderOpen,
  Globe,
  LayoutDashboard,
  type LucideIcon,
  Mail,
  Network,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Waypoints,
} from "lucide-react";
import type { MessageKey } from "../i18n";
import type { es } from "../i18n/es";

export type SectionGroup = "workspace" | "collection" | "analysis" | "system";

type PlannedKey = {
  [K in keyof typeof es]: (typeof es)[K] extends string ? never : K;
}[keyof typeof es];

export interface SectionDef {
  id: string;
  path: string;
  /** Nombre de producto: no se traduce. */
  label: string;
  group: SectionGroup;
  icon: LucideIcon;
  summaryKey: MessageKey;
  /** Capacidades previstas de una sección aún no implementada. */
  plannedKey?: PlannedKey;
  /** Términos adicionales para la paleta de comandos (en cualquier idioma). */
  keywords?: readonly string[];
  /** Otras rutas en las que la sección se marca como activa en la navegación. */
  activePrefix?: string;
}

/**
 * Registro único de secciones: alimenta el router, la barra lateral y la paleta de comandos.
 * El orden es el de la especificación del producto.
 */
export const SECTIONS = [
  {
    id: "dashboard",
    path: "/",
    label: "Dashboard",
    group: "workspace",
    icon: LayoutDashboard,
    summaryKey: "section.dashboard.summary",
    keywords: ["inicio", "home"],
  },
  {
    id: "new-investigation",
    path: "/investigations/new",
    label: "New Investigation",
    group: "workspace",
    icon: FilePlus2,
    summaryKey: "section.newInvestigation.summary",
    keywords: ["crear", "nueva", "create"],
  },
  {
    id: "investigations",
    path: "/investigations",
    label: "Investigations",
    group: "workspace",
    icon: FolderOpen,
    summaryKey: "section.investigations.summary",
    keywords: ["casos", "abrir", "cases"],
    activePrefix: "/investigations/",
  },
  {
    id: "domain",
    path: "/domain",
    label: "Domain Intelligence",
    group: "collection",
    icon: Globe,
    summaryKey: "section.domain.summary",
    plannedKey: "section.domain.planned",
    keywords: ["dns", "whois", "rdap", "subdominios", "subdomains"],
  },
  {
    id: "ip",
    path: "/ip",
    label: "IP Intelligence",
    group: "collection",
    icon: Network,
    summaryKey: "section.ip.summary",
    keywords: ["asn", "geolocalizacion", "geolocation", "ptr"],
  },
  {
    id: "email",
    path: "/email",
    label: "Email Intelligence",
    group: "collection",
    icon: Mail,
    summaryKey: "section.email.summary",
    keywords: ["correo", "spf", "dmarc", "dkim", "hibp", "filtraciones", "breach", "pwned"],
  },
  {
    id: "certificate",
    path: "/certificate",
    label: "Certificate Intelligence",
    group: "collection",
    icon: ShieldCheck,
    summaryKey: "section.certificate.summary",
    keywords: ["ct", "tls", "x509", "ssl", "certificado", "certificate", "san"],
  },
  {
    id: "metadata",
    path: "/metadata",
    label: "Metadata Analysis",
    group: "collection",
    icon: FileSearch,
    summaryKey: "section.metadata.summary",
    keywords: ["exif", "archivos", "documentos", "files"],
  },
  {
    id: "organization",
    path: "/organization",
    label: "Organization Intelligence",
    group: "collection",
    icon: Building2,
    summaryKey: "section.organization.summary",
    keywords: ["empresa", "corporativo", "company"],
  },
  {
    id: "threat",
    path: "/threat",
    label: "Threat Intelligence",
    group: "collection",
    icon: ShieldAlert,
    summaryKey: "section.threat.summary",
    keywords: ["ioc", "reputacion", "reputation", "malware"],
  },
  {
    id: "graph",
    path: "/graph",
    label: "Relationship Graph",
    group: "analysis",
    icon: Waypoints,
    summaryKey: "section.graph.summary",
    keywords: ["grafo", "relaciones", "red", "relations"],
  },
  {
    id: "reports",
    path: "/reports",
    label: "Reports",
    group: "analysis",
    icon: FileText,
    summaryKey: "section.reports.summary",
    keywords: ["informe", "exportar", "pdf", "report"],
  },
  {
    id: "settings",
    path: "/settings",
    label: "Settings",
    group: "system",
    icon: Settings,
    summaryKey: "section.settings.summary",
    keywords: ["configuracion", "ajustes", "idioma", "language", "api"],
  },
] as const satisfies readonly SectionDef[];

export type Section = (typeof SECTIONS)[number];
export type SectionPath = Section["path"];

export function sectionsByGroup(group: SectionGroup): Section[] {
  return SECTIONS.filter((section) => section.group === group);
}

/** Sección a la que pertenece una ruta (exacta, o por prefijo para rutas de detalle). */
export function findSectionByPath(path: string): Section | undefined {
  return (
    SECTIONS.find((section) => section.path === path) ??
    SECTIONS.find(
      (section): boolean =>
        "activePrefix" in section &&
        path.startsWith(section.activePrefix) &&
        !SECTIONS.some((other) => other.path === path),
    )
  );
}
