/**
 * Categorías de información: cada área de recogida tiene un color fijo, el mismo en la barra
 * lateral, las cabeceras, el dashboard, el grafo y los informes de la interfaz. Los valores
 * están en `ui/styles/index.css` (`--cat-*`), uno por tema.
 *
 * El orden es el validado para daltonismo entre vecinos: las barras apiladas lo respetan.
 */
export const CATEGORIES = [
  "domain",
  "certificate",
  "email",
  "organization",
  "ip",
  "metadata",
  "threat",
] as const;
export type Category = (typeof CATEGORIES)[number];

/**
 * Clases de Tailwind de cada categoría. Literales completos a propósito: Tailwind solo genera
 * las clases que encuentra escritas en el código.
 */
export const CATEGORY_CLASSES: Record<
  Category,
  { text: string; bg: string; soft: string; border: string }
> = {
  domain: {
    text: "text-cat-domain",
    bg: "bg-cat-domain",
    soft: "bg-cat-domain/10",
    border: "border-cat-domain/35",
  },
  certificate: {
    text: "text-cat-certificate",
    bg: "bg-cat-certificate",
    soft: "bg-cat-certificate/10",
    border: "border-cat-certificate/35",
  },
  email: {
    text: "text-cat-email",
    bg: "bg-cat-email",
    soft: "bg-cat-email/10",
    border: "border-cat-email/35",
  },
  organization: {
    text: "text-cat-organization",
    bg: "bg-cat-organization",
    soft: "bg-cat-organization/10",
    border: "border-cat-organization/35",
  },
  ip: {
    text: "text-cat-ip",
    bg: "bg-cat-ip",
    soft: "bg-cat-ip/10",
    border: "border-cat-ip/35",
  },
  metadata: {
    text: "text-cat-metadata",
    bg: "bg-cat-metadata",
    soft: "bg-cat-metadata/10",
    border: "border-cat-metadata/35",
  },
  threat: {
    text: "text-cat-threat",
    bg: "bg-cat-threat",
    soft: "bg-cat-threat/10",
    border: "border-cat-threat/35",
  },
};

/** Sección de recogida → categoría. Las demás secciones usan el acento de marca. */
export const SECTION_CATEGORY: Partial<Record<string, Category>> = {
  domain: "domain",
  certificate: "certificate",
  email: "email",
  organization: "organization",
  ip: "ip",
  metadata: "metadata",
  threat: "threat",
};

/**
 * Token de color de cada categoría visual del grafo (tipo de entidad o papel). Los papeles
 * derivados usan una variante de la familia de su tipo: un subdominio es un dominio más claro.
 */
const ENTITY_TOKENS: Record<string, string> = {
  domain: "--cat-domain",
  subdomain: "--cat-domain-alt",
  ip: "--cat-ip",
  netblock: "--cat-ip-alt",
  asn: "--cat-ip-deep",
  certificate: "--cat-certificate",
  certificate_authority: "--cat-certificate-alt",
  email: "--cat-email",
  breach: "--cat-threat-alt",
  organization: "--cat-organization",
  registrar: "--cat-organization-alt",
  document: "--cat-metadata",
  malware: "--cat-threat",
};
export const NEUTRAL_TOKEN = "--cat-neutral";

/** Variable CSS del color de una categoría del grafo (o la neutra si no tiene color propio). */
export function entityToken(category: string): string {
  return ENTITY_TOKENS[category] ?? NEUTRAL_TOKEN;
}

/** Categoría visual de un nodo del grafo: su papel si lo tiene, si no su tipo. */
export function nodeCategory(node: { kind: string; role?: string | null }): string {
  return node.role ?? node.kind;
}

/** Familia (categoría de información) de un tipo de entidad o papel, si la tiene. */
const ENTITY_FAMILY: Record<string, Category> = {
  domain: "domain",
  subdomain: "domain",
  ip: "ip",
  netblock: "ip",
  asn: "ip",
  certificate: "certificate",
  certificate_authority: "certificate",
  email: "email",
  breach: "threat",
  organization: "organization",
  registrar: "organization",
  document: "metadata",
  malware: "threat",
};

export function entityFamily(category: string): Category | null {
  return ENTITY_FAMILY[category] ?? null;
}
