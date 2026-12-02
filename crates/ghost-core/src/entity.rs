//! Entidades y su forma canónica.
//!
//! Dos valores que representan lo mismo deben producir la misma forma canónica: es lo que
//! permite deduplicar (`entity` es única por `(kind, canonical_value)`).

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum EntityKind {
    Domain,
    Ip,
    Netblock,
    Asn,
    Certificate,
    Organization,
    Email,
    Document,
    Indicator,
    Url,
    /// Filtración de datos conocida (catálogo de Have I Been Pwned).
    Breach,
    /// Familia de malware (según las fuentes de threat intelligence).
    Malware,
}

impl EntityKind {
    /// Código guardado en la base de datos (coincide con el `CHECK` de `entity.kind`).
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Domain => "domain",
            Self::Ip => "ip",
            Self::Netblock => "netblock",
            Self::Asn => "asn",
            Self::Certificate => "certificate",
            Self::Organization => "organization",
            Self::Email => "email",
            Self::Document => "document",
            Self::Indicator => "indicator",
            Self::Url => "url",
            Self::Breach => "breach",
            Self::Malware => "malware",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        [
            Self::Domain,
            Self::Ip,
            Self::Netblock,
            Self::Asn,
            Self::Certificate,
            Self::Organization,
            Self::Email,
            Self::Document,
            Self::Indicator,
            Self::Url,
            Self::Breach,
            Self::Malware,
        ]
        .into_iter()
        .find(|k| k.as_str() == value)
    }
}

/// Referencia a una entidad por su forma canónica. Solo se construye con valores ya
/// normalizados (constructores de este módulo).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EntityRef {
    kind: EntityKind,
    canonical: String,
    display: String,
}

impl EntityRef {
    pub fn kind(&self) -> EntityKind {
        self.kind
    }

    pub fn canonical(&self) -> &str {
        &self.canonical
    }

    /// Forma legible (p. ej. dominio internacionalizado en Unicode).
    pub fn display(&self) -> &str {
        &self.display
    }

    /// Identificador normalizado y estable entre módulos e investigaciones (`domain:example.com`).
    pub fn key(&self) -> String {
        entity_key(self.kind.as_str(), &self.canonical)
    }

    pub fn domain(input: &str) -> Result<Self, CanonicalError> {
        let canonical = canonical_domain(input)?;
        let (display, _) = idna::domain_to_unicode(&canonical);
        Ok(Self {
            kind: EntityKind::Domain,
            canonical,
            display,
        })
    }

    pub fn ip(input: &str) -> Result<Self, CanonicalError> {
        let ip: IpAddr = input
            .trim()
            .parse()
            .map_err(|_| CanonicalError::InvalidIp)?;
        // Display de `Ipv6Addr` sigue RFC 5952 (forma comprimida en minúsculas).
        let canonical = ip.to_string();
        Ok(Self {
            kind: EntityKind::Ip,
            display: canonical.clone(),
            canonical,
        })
    }

    /// IP ya validada como `IpAddr`.
    pub fn from_ip(ip: IpAddr) -> Self {
        let canonical = ip.to_string();
        Self {
            kind: EntityKind::Ip,
            display: canonical.clone(),
            canonical,
        }
    }

    /// Sistema autónomo: forma canónica `AS15169`.
    pub fn asn(number: u32) -> Result<Self, CanonicalError> {
        if !crate::ip::is_public_asn(number) {
            return Err(CanonicalError::InvalidAsn);
        }
        let canonical = format!("AS{number}");
        Ok(Self {
            kind: EntityKind::Asn,
            display: canonical.clone(),
            canonical,
        })
    }

    /// Bloque de red en notación CIDR, con los bits de host a cero.
    pub fn netblock(cidr: crate::ip::Cidr) -> Self {
        let canonical = cidr.to_string();
        Self {
            kind: EntityKind::Netblock,
            display: canonical.clone(),
            canonical,
        }
    }

    /// Certificado X.509 identificado por la huella SHA-256 de su DER (64 caracteres hex en
    /// minúsculas): es la misma venga de un log de CT o de un servidor. `name` (CN o primer
    /// nombre del SAN) solo sirve para la etiqueta legible.
    pub fn certificate(sha256: &str, name: Option<&str>) -> Result<Self, CanonicalError> {
        let canonical = sha256.trim().replace(':', "").to_ascii_lowercase();
        if canonical.len() != 64 || !canonical.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CanonicalError::InvalidFingerprint);
        }
        let short = &canonical[..12];
        let display = match name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(name) => format!("{name} · {short}"),
            None => format!("sha256 {short}"),
        };
        Ok(Self {
            kind: EntityKind::Certificate,
            canonical,
            display,
        })
    }

    /// Archivo analizado, identificado por el SHA-256 de su contenido: el mismo archivo con
    /// otro nombre es la misma entidad. `name` (nombre del archivo, sin ruta) solo sirve para la
    /// etiqueta legible.
    pub fn document(sha256: &str, name: Option<&str>) -> Result<Self, CanonicalError> {
        let canonical = sha256.trim().to_ascii_lowercase();
        if canonical.len() != 64 || !canonical.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CanonicalError::InvalidFingerprint);
        }
        let short = &canonical[..12];
        let display = match name.map(str::trim).filter(|n| !n.is_empty()) {
            Some(name) => format!("{name} · {short}"),
            None => format!("sha256 {short}"),
        };
        Ok(Self {
            kind: EntityKind::Document,
            canonical,
            display,
        })
    }

    /// Dirección de correo. El dominio se normaliza como cualquier dominio (IDNA, minúsculas) y
    /// la parte local se pasa a minúsculas: en la práctica ningún proveedor distingue
    /// mayúsculas, y así `Ana@Example.com` y `ana@example.com` son la misma entidad. No se
    /// admiten partes locales entrecomilladas (RFC 5321 §4.1.2), inexistentes en la práctica.
    pub fn email(input: &str) -> Result<Self, CanonicalError> {
        let value = input.trim();
        let value = value
            .strip_prefix("mailto:")
            .or_else(|| value.strip_prefix("MAILTO:"))
            .unwrap_or(value);
        let (local, domain) = value.rsplit_once('@').ok_or(CanonicalError::InvalidEmail)?;
        if !is_valid_local_part(local) {
            return Err(CanonicalError::InvalidEmail);
        }
        let domain = EntityRef::domain(domain).map_err(|_| CanonicalError::InvalidEmail)?;
        let local = local.to_lowercase();
        let canonical = format!("{local}@{}", domain.canonical());
        if canonical.len() > MAX_EMAIL_LEN {
            return Err(CanonicalError::InvalidEmail);
        }
        Ok(Self {
            kind: EntityKind::Email,
            display: format!("{local}@{}", domain.display()),
            canonical,
        })
    }

    /// Filtración del catálogo de Have I Been Pwned, identificada por su `Name` (estable en
    /// HIBP). `title` es el nombre legible.
    pub fn breach(name: &str, title: Option<&str>) -> Result<Self, CanonicalError> {
        let name = name.trim();
        if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
            return Err(CanonicalError::Empty);
        }
        let display = title
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .unwrap_or(name)
            .to_owned();
        Ok(Self {
            kind: EntityKind::Breach,
            canonical: name.to_lowercase(),
            display,
        })
    }

    /// Familia de malware por su nombre (`Emotet`, `Cobalt Strike`). Las fuentes escriben el
    /// mismo nombre con variaciones de mayúsculas, espacios y guiones (`CobaltStrike`,
    /// `cobalt_strike`): la forma canónica las elimina para que converjan.
    pub fn malware(name: &str) -> Result<Self, CanonicalError> {
        let display = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if display.is_empty() || display.len() > 128 || display.chars().any(char::is_control) {
            return Err(CanonicalError::Empty);
        }
        let canonical: String = display
            .chars()
            .filter(|c| c.is_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect();
        if canonical.is_empty() {
            return Err(CanonicalError::Empty);
        }
        Ok(Self {
            kind: EntityKind::Malware,
            canonical,
            display,
        })
    }

    /// Hash de un archivo. Un SHA-256 es el propio archivo (entidad `document`, la misma que
    /// crea Metadata Intelligence); un MD5 o SHA-1 es un indicador (`md5:<hex>`, `sha1:<hex>`)
    /// porque no permite derivar el SHA-256. Acepta el prefijo `md5:`/`sha1:`/`sha256:`.
    pub fn file_hash(input: &str) -> Result<Self, CanonicalError> {
        let value = input.trim().to_ascii_lowercase();
        let hex = value
            .split_once(':')
            .filter(|(algo, _)| matches!(*algo, "md5" | "sha1" | "sha256"))
            .map_or(value.as_str(), |(_, hex)| hex);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(CanonicalError::InvalidHash);
        }
        let algo = match hex.len() {
            64 => return Self::document(hex, None),
            40 => "sha1",
            32 => "md5",
            _ => return Err(CanonicalError::InvalidHash),
        };
        Ok(Self {
            kind: EntityKind::Indicator,
            canonical: format!("{algo}:{hex}"),
            display: format!("{algo} {hex}"),
        })
    }

    pub fn organization(name: &str) -> Result<Self, CanonicalError> {
        let display = name.split_whitespace().collect::<Vec<_>>().join(" ");
        if display.is_empty() {
            return Err(CanonicalError::Empty);
        }
        Ok(Self {
            kind: EntityKind::Organization,
            canonical: display.to_lowercase(),
            display,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum CanonicalError {
    #[error("valor vacío")]
    Empty,
    #[error("es una dirección IP, no un dominio")]
    IsIpAddress,
    #[error("dominio no válido")]
    InvalidDomain,
    #[error("el dominio debe tener al menos dos etiquetas (p. ej. example.com)")]
    SingleLabel,
    #[error("el dominio es un sufijo público, no un dominio registrable")]
    PublicSuffix,
    #[error("dirección IP no válida")]
    InvalidIp,
    #[error("la dirección no es pública (privada, reservada o de documentación)")]
    NonPublicIp,
    #[error("número de sistema autónomo no válido o reservado")]
    InvalidAsn,
    #[error("bloque de red no válido (se espera notación CIDR, p. ej. 192.0.2.0/24)")]
    InvalidNetblock,
    #[error("huella de certificado no válida (se espera SHA-256 en hexadecimal)")]
    InvalidFingerprint,
    #[error("dirección de correo no válida")]
    InvalidEmail,
    #[error("hash no válido (se espera MD5, SHA-1 o SHA-256 en hexadecimal)")]
    InvalidHash,
}

const MAX_DOMAIN_LEN: usize = 253;
const MAX_EMAIL_LEN: usize = 254;
const MAX_LOCAL_LEN: usize = 64;

/// Parte local en forma de «dot-atom» (RFC 5322 §3.4.1).
fn is_valid_local_part(local: &str) -> bool {
    const SPECIALS: &[u8] = b"!#$%&'*+/=?^_`{|}~-";
    !local.is_empty()
        && local.len() <= MAX_LOCAL_LEN
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || SPECIALS.contains(&b))
}
const MAX_LABEL_LEN: usize = 63;

/// Forma canónica de un nombre de dominio: ASCII (IDNA/punycode), minúsculas, sin punto final.
///
/// Acepta también una URL (`https://example.com/ruta`) y extrae el host. Admite `_` en las
/// etiquetas porque aparece en nombres DNS reales (`_dmarc.example.com`).
pub fn canonical_domain(input: &str) -> Result<String, CanonicalError> {
    let mut value = input.trim().to_owned();
    if value.contains("://") {
        let parsed = url::Url::parse(&value).map_err(|_| CanonicalError::InvalidDomain)?;
        value = parsed
            .host_str()
            .ok_or(CanonicalError::InvalidDomain)?
            .to_owned();
    }
    let value = value.trim_end_matches('.');
    if value.is_empty() {
        return Err(CanonicalError::Empty);
    }
    if value.parse::<IpAddr>().is_ok() || value.starts_with('[') {
        return Err(CanonicalError::IsIpAddress);
    }

    let ascii = idna::domain_to_ascii(value).map_err(|_| CanonicalError::InvalidDomain)?;
    if ascii.len() > MAX_DOMAIN_LEN {
        return Err(CanonicalError::InvalidDomain);
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    for label in &labels {
        let valid_chars = label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        if label.is_empty()
            || label.len() > MAX_LABEL_LEN
            || !valid_chars
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return Err(CanonicalError::InvalidDomain);
        }
    }
    if labels.len() < 2 {
        return Err(CanonicalError::SingleLabel);
    }
    if registrable_domain(&ascii).is_none() {
        return Err(CanonicalError::PublicSuffix);
    }
    Ok(ascii)
}

/// Identificador normalizado `<tipo>:<forma canónica>`: dos módulos que encuentran la misma
/// entidad producen la misma clave.
pub fn entity_key(kind: &str, canonical: &str) -> String {
    format!("{kind}:{canonical}")
}

/// `true` si el dominio canónico es un subdominio (no es el dominio registrable).
pub fn is_subdomain(canonical: &str) -> bool {
    registrable_domain(canonical).is_some_and(|registrable| registrable != canonical)
}

/// Dominio registrable según la Public Suffix List (`www.bbc.co.uk` → `bbc.co.uk`).
pub fn registrable_domain(canonical: &str) -> Option<String> {
    psl::domain_str(canonical).map(str::to_owned)
}

/// `true` si `name` es `parent` o un subdominio suyo (por etiquetas, no por sufijo de texto).
pub fn is_within(name: &str, parent: &str) -> bool {
    name == parent
        || name
            .strip_suffix(parent)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_case_trailing_dot_and_urls() {
        assert_eq!(
            canonical_domain(" WWW.Example.COM. ").as_deref(),
            Ok("www.example.com")
        );
        assert_eq!(
            canonical_domain("https://Sub.Example.com:8443/path?q=1").as_deref(),
            Ok("sub.example.com")
        );
    }

    #[test]
    fn converts_internationalized_names_to_punycode() {
        let entity = EntityRef::domain("Bücher.example").unwrap();
        assert_eq!(entity.canonical(), "xn--bcher-kva.example");
        assert_eq!(entity.display(), "bücher.example");
    }

    #[test]
    fn accepts_underscore_labels_used_in_dns() {
        assert_eq!(
            canonical_domain("_dmarc.example.com").as_deref(),
            Ok("_dmarc.example.com")
        );
    }

    #[test]
    fn rejects_invalid_domains() {
        assert_eq!(canonical_domain(""), Err(CanonicalError::Empty));
        assert_eq!(
            canonical_domain("192.0.2.1"),
            Err(CanonicalError::IsIpAddress)
        );
        assert_eq!(
            canonical_domain("localhost"),
            Err(CanonicalError::SingleLabel)
        );
        assert_eq!(
            canonical_domain("-bad.example.com"),
            Err(CanonicalError::InvalidDomain)
        );
        assert_eq!(
            canonical_domain("a..example.com"),
            Err(CanonicalError::InvalidDomain)
        );
        assert_eq!(
            canonical_domain("exa mple.com"),
            Err(CanonicalError::InvalidDomain)
        );
        assert_eq!(canonical_domain("co.uk"), Err(CanonicalError::PublicSuffix));
        assert_eq!(
            canonical_domain(&format!("{}.com", "a".repeat(64))),
            Err(CanonicalError::InvalidDomain)
        );
    }

    #[test]
    fn registrable_domain_uses_public_suffix_list() {
        assert_eq!(
            registrable_domain("www.bbc.co.uk").as_deref(),
            Some("bbc.co.uk")
        );
        assert_eq!(
            registrable_domain("a.b.example.com").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn within_compares_whole_labels() {
        assert!(is_within("a.example.com", "example.com"));
        assert!(is_within("example.com", "example.com"));
        assert!(!is_within("badexample.com", "example.com"));
    }

    #[test]
    fn ip_addresses_are_canonicalized() {
        assert_eq!(
            EntityRef::ip(" 2001:DB8:0:0::1 ").unwrap().canonical(),
            "2001:db8::1"
        );
        assert_eq!(
            EntityRef::ip("192.0.2.10").unwrap().canonical(),
            "192.0.2.10"
        );
        assert_eq!(EntityRef::ip("999.1.1.1"), Err(CanonicalError::InvalidIp));
    }

    #[test]
    fn organizations_are_deduplicated_case_insensitively() {
        let a = EntityRef::organization("  MarkMonitor   Inc. ").unwrap();
        let b = EntityRef::organization("markmonitor inc.").unwrap();
        assert_eq!(a.canonical(), b.canonical());
        assert_eq!(a.display(), "MarkMonitor Inc.");
    }

    #[test]
    fn certificates_are_keyed_by_sha256() {
        let hex = "56986996436E5EFD8E9355479C92C97AC3A5C1D25699783239674CB44D0C5220";
        let a = EntityRef::certificate(hex, Some("example.com")).unwrap();
        let colons: Vec<String> = hex
            .as_bytes()
            .chunks(2)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect();
        let b = EntityRef::certificate(&colons.join(":"), None).unwrap();
        assert_eq!(a.key(), b.key());
        assert_eq!(a.display(), "example.com · 56986996436e");
        assert_eq!(b.display(), "sha256 56986996436e");
        assert_eq!(
            EntityRef::certificate("abc", None),
            Err(CanonicalError::InvalidFingerprint)
        );
    }

    #[test]
    fn documents_are_keyed_by_content_hash() {
        let hex = "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD";
        let a = EntityRef::document(hex, Some("informe.pdf")).unwrap();
        let b = EntityRef::document(&hex.to_lowercase(), Some("copia.pdf")).unwrap();
        assert_eq!(a.key(), b.key());
        assert_eq!(a.kind(), EntityKind::Document);
        assert_eq!(a.display(), "informe.pdf · ba7816bf8f01");
        assert_eq!(
            EntityRef::document("xyz", None),
            Err(CanonicalError::InvalidFingerprint)
        );
    }

    #[test]
    fn emails_are_normalized() {
        let a = EntityRef::email(" Ana.Garcia+news@Example.COM ").unwrap();
        assert_eq!(a.canonical(), "ana.garcia+news@example.com");
        assert_eq!(a.key(), "email:ana.garcia+news@example.com");
        let idn = EntityRef::email("mailto:info@Bücher.example").unwrap();
        assert_eq!(idn.canonical(), "info@xn--bcher-kva.example");
        assert_eq!(idn.display(), "info@bücher.example");
        for bad in [
            "",
            "ana",
            "@example.com",
            "ana@",
            "a..b@example.com",
            ".a@example.com",
            "a b@example.com",
            "ana@localhost",
            "ana@192.0.2.1",
            "\"a\"@example.com",
        ] {
            assert_eq!(
                EntityRef::email(bad),
                Err(CanonicalError::InvalidEmail),
                "{bad}"
            );
        }
        assert!(EntityRef::email(&format!("{}@example.com", "a".repeat(65))).is_err());
    }

    #[test]
    fn breaches_use_the_hibp_name() {
        let b = EntityRef::breach("Adobe", Some("Adobe")).unwrap();
        assert_eq!(b.key(), "breach:adobe");
        assert_eq!(
            EntityRef::breach("LinkedIn", None).unwrap().display(),
            "LinkedIn"
        );
        assert!(EntityRef::breach(" ", None).is_err());
    }

    #[test]
    fn keys_are_stable_across_spellings() {
        let a = EntityRef::domain("WWW.Example.com.").unwrap();
        let b = EntityRef::domain("https://www.example.com/x").unwrap();
        assert_eq!(a.key(), "domain:www.example.com");
        assert_eq!(a.key(), b.key());
        assert_eq!(
            EntityRef::ip("2001:DB8::0:1").unwrap().key(),
            "ip:2001:db8::1"
        );
    }

    #[test]
    fn subdomains_are_detected_with_the_public_suffix_list() {
        assert!(is_subdomain("www.bbc.co.uk"));
        assert!(!is_subdomain("bbc.co.uk"));
    }

    #[test]
    fn kind_codes_round_trip() {
        for kind in [EntityKind::Domain, EntityKind::Ip, EntityKind::Organization] {
            assert_eq!(EntityKind::parse(kind.as_str()), Some(kind));
        }
    }

    #[test]
    fn malware_names_converge_across_spellings() {
        let a = EntityRef::malware("Cobalt Strike").unwrap();
        let b = EntityRef::malware("cobalt_strike").unwrap();
        let c = EntityRef::malware("CobaltStrike").unwrap();
        assert_eq!(a.key(), "malware:cobaltstrike");
        assert_eq!(a.key(), b.key());
        assert_eq!(a.key(), c.key());
        assert_eq!(a.display(), "Cobalt Strike");
        assert!(EntityRef::malware(" - ").is_err());
    }

    #[test]
    fn file_hashes_by_length() {
        let sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let doc = EntityRef::file_hash(&sha256.to_uppercase()).unwrap();
        assert_eq!(doc.kind(), EntityKind::Document);
        assert_eq!(doc.canonical(), sha256);
        let md5 = EntityRef::file_hash("MD5:44D88612FEA8A8F36DE82E1278ABB02F").unwrap();
        assert_eq!(md5.kind(), EntityKind::Indicator);
        assert_eq!(md5.key(), "indicator:md5:44d88612fea8a8f36de82e1278abb02f");
        let sha1 = EntityRef::file_hash("3395856ce81f2b7382dee72602f798b642f14140").unwrap();
        assert_eq!(
            sha1.canonical(),
            "sha1:3395856ce81f2b7382dee72602f798b642f14140"
        );
        assert!(EntityRef::file_hash("xyz").is_err());
        assert!(EntityRef::file_hash("44d88612fea8a8f36de82e1278abb02").is_err());
        assert!(EntityRef::file_hash("md5:3395856ce81f2b7382dee72602f798b642f14140g").is_err());
    }
}
