//! Direcciones IP, bloques de red (CIDR) y sistemas autónomos.
//!
//! Reglas puras, sin E/S: clasificación de direcciones (solo las públicas se investigan en
//! fuentes externas), forma canónica de bloques y de números de AS.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::entity::CanonicalError;

/// Ámbito de una dirección. Solo `Public` tiene sentido consultar en RDAP, BGP o geolocalización.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "specta", derive(specta::Type))]
#[serde(rename_all = "snake_case")]
pub enum IpScope {
    Public,
    /// Redes privadas (RFC 1918, ULA `fc00::/7`) y CGNAT (`100.64.0.0/10`).
    Private,
    Loopback,
    LinkLocal,
    Multicast,
    /// Rangos de documentación (RFC 5737, RFC 3849): nunca existen en Internet.
    Documentation,
    /// Sin especificar, difusión, uso futuro, pruebas de rendimiento y demás rangos especiales.
    Reserved,
}

impl IpScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Loopback => "loopback",
            Self::LinkLocal => "link_local",
            Self::Multicast => "multicast",
            Self::Documentation => "documentation",
            Self::Reserved => "reserved",
        }
    }
}

pub fn ip_scope(ip: IpAddr) -> IpScope {
    match ip {
        IpAddr::V4(v4) => ipv4_scope(v4),
        IpAddr::V6(v6) => ipv6_scope(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u8) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    };
    (u32::from(ip) & mask) == (u32::from(Ipv4Addr::from(net)) & mask)
}

fn ipv4_scope(ip: Ipv4Addr) -> IpScope {
    if ip.is_loopback() {
        IpScope::Loopback
    } else if ip.is_private() || in_v4(ip, [100, 64, 0, 0], 10) {
        IpScope::Private
    } else if ip.is_link_local() {
        IpScope::LinkLocal
    } else if ip.is_multicast() {
        IpScope::Multicast
    } else if ip.is_documentation() {
        IpScope::Documentation
    } else if in_v4(ip, [0, 0, 0, 0], 8)
        || in_v4(ip, [192, 0, 0, 0], 24)
        || in_v4(ip, [198, 18, 0, 0], 15)
        || in_v4(ip, [240, 0, 0, 0], 4)
    {
        // 0/8 incluye 0.0.0.0; 240/4 incluye la difusión 255.255.255.255.
        IpScope::Reserved
    } else {
        IpScope::Public
    }
}

fn in_v6(ip: Ipv6Addr, net: Ipv6Addr, len: u8) -> bool {
    let mask = if len == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    (u128::from(ip) & mask) == (u128::from(net) & mask)
}

fn ipv6_scope(ip: Ipv6Addr) -> IpScope {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_scope(v4);
    }
    let net = |s: &str| s.parse::<Ipv6Addr>().unwrap_or(Ipv6Addr::UNSPECIFIED);
    if ip.is_loopback() {
        IpScope::Loopback
    } else if ip.is_unspecified() {
        IpScope::Reserved
    } else if ip.is_multicast() {
        IpScope::Multicast
    } else if in_v6(ip, net("fe80::"), 10) {
        IpScope::LinkLocal
    } else if in_v6(ip, net("fc00::"), 7) {
        IpScope::Private
    } else if in_v6(ip, net("2001:db8::"), 32) || in_v6(ip, net("3fff::"), 20) {
        IpScope::Documentation
    } else if !in_v6(ip, net("2000::"), 3)
        || in_v6(ip, net("2001:2::"), 48)
        || in_v6(ip, net("2001:10::"), 28)
        || in_v6(ip, net("2001:20::"), 28)
    {
        // Fuera de 2000::/3 no hay unidifusión global asignada.
        IpScope::Reserved
    } else {
        IpScope::Public
    }
}

/// Bloque de red en forma canónica: dirección de red (bits de host a cero) y longitud.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    network: IpAddr,
    len: u8,
}

impl Cidr {
    pub fn new(addr: IpAddr, len: u8) -> Result<Self, CanonicalError> {
        let network = match addr {
            IpAddr::V4(v4) if len <= 32 => {
                let mask = if len == 0 {
                    0
                } else {
                    u32::MAX << (32 - u32::from(len))
                };
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) if len <= 128 => {
                let mask = if len == 0 {
                    0
                } else {
                    u128::MAX << (128 - u32::from(len))
                };
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
            _ => return Err(CanonicalError::InvalidNetblock),
        };
        Ok(Self { network, len })
    }

    /// Acepta `a.b.c.d/nn` o `x::/nn`. Los bits de host se ponen a cero
    /// (`192.0.2.77/24` → `192.0.2.0/24`).
    pub fn parse(input: &str) -> Result<Self, CanonicalError> {
        let (addr, len) = input
            .trim()
            .split_once('/')
            .ok_or(CanonicalError::InvalidNetblock)?;
        let addr: IpAddr = addr
            .trim()
            .parse()
            .map_err(|_| CanonicalError::InvalidNetblock)?;
        let len: u8 = len
            .trim()
            .parse()
            .map_err(|_| CanonicalError::InvalidNetblock)?;
        Self::new(addr, len)
    }

    pub const fn network(&self) -> IpAddr {
        self.network
    }

    pub const fn prefix_len(&self) -> u8 {
        self.len
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => in_v4(ip, net.octets(), self.len),
            (IpAddr::V6(net), IpAddr::V6(ip)) => in_v6(ip, net, self.len),
            _ => false,
        }
    }
}

impl std::fmt::Display for Cidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.len)
    }
}

/// Bloques CIDR mínimos que cubren exactamente el rango `[start, end]`. Vacío si el rango no
/// es válido (familias distintas o `start > end`).
pub fn range_to_cidrs(start: IpAddr, end: IpAddr) -> Vec<Cidr> {
    let (start, end, bits, v4) = match (start, end) {
        (IpAddr::V4(s), IpAddr::V4(e)) => {
            (u128::from(u32::from(s)), u128::from(u32::from(e)), 32, true)
        }
        (IpAddr::V6(s), IpAddr::V6(e)) => (u128::from(s), u128::from(e), 128, false),
        _ => return Vec::new(),
    };
    if start > end {
        return Vec::new();
    }
    // Último valor del bloque alineado de 2^size direcciones que empieza en `start`.
    let block_last = |start: u128, size: u32| {
        if size >= 128 {
            u128::MAX
        } else {
            start + ((1_u128 << size) - 1)
        }
    };
    let mut out = Vec::new();
    let mut current = start;
    loop {
        // Bloque más grande alineado en `current` que no se sale del rango.
        let mut size = if current == 0 {
            bits
        } else {
            current.trailing_zeros().min(bits)
        };
        while size > 0 && block_last(current, size) > end {
            size -= 1;
        }
        let addr = if v4 {
            IpAddr::V4(Ipv4Addr::from(u32::try_from(current).unwrap_or(0)))
        } else {
            IpAddr::V6(Ipv6Addr::from(current))
        };
        if let Ok(cidr) = Cidr::new(addr, u8::try_from(bits - size).unwrap_or(0)) {
            out.push(cidr);
        }
        let last = block_last(current, size);
        if last >= end {
            break;
        }
        current = last + 1;
    }
    out
}

/// Número de AS a partir de `AS15169`, `as15169` o `15169`.
pub fn parse_asn(input: &str) -> Result<u32, CanonicalError> {
    let value = input.trim();
    let digits = value
        .strip_prefix("AS")
        .or_else(|| value.strip_prefix("as"))
        .or_else(|| value.strip_prefix("As"))
        .unwrap_or(value);
    let number: u32 = digits.parse().map_err(|_| CanonicalError::InvalidAsn)?;
    if is_public_asn(number) {
        Ok(number)
    } else {
        Err(CanonicalError::InvalidAsn)
    }
}

/// `false` para los AS reservados, privados o de documentación (RFC 6996, 5398, 7300, 7607).
pub const fn is_public_asn(number: u32) -> bool {
    !matches!(
        number,
        0 | 23_456 | 64_496..=65_551 | 4_200_000_000..=u32::MAX
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies_ipv4_scopes() {
        assert_eq!(ip_scope(ip("8.8.8.8")), IpScope::Public);
        assert_eq!(ip_scope(ip("10.1.2.3")), IpScope::Private);
        assert_eq!(ip_scope(ip("100.64.0.1")), IpScope::Private);
        assert_eq!(ip_scope(ip("127.0.0.1")), IpScope::Loopback);
        assert_eq!(ip_scope(ip("169.254.1.1")), IpScope::LinkLocal);
        assert_eq!(ip_scope(ip("224.0.0.1")), IpScope::Multicast);
        assert_eq!(ip_scope(ip("192.0.2.10")), IpScope::Documentation);
        assert_eq!(ip_scope(ip("0.0.0.0")), IpScope::Reserved);
        assert_eq!(ip_scope(ip("255.255.255.255")), IpScope::Reserved);
        assert_eq!(ip_scope(ip("198.18.0.1")), IpScope::Reserved);
    }

    #[test]
    fn classifies_ipv6_scopes() {
        assert_eq!(ip_scope(ip("2606:4700:4700::1111")), IpScope::Public);
        assert_eq!(ip_scope(ip("::1")), IpScope::Loopback);
        assert_eq!(ip_scope(ip("fd00::1")), IpScope::Private);
        assert_eq!(ip_scope(ip("fe80::1")), IpScope::LinkLocal);
        assert_eq!(ip_scope(ip("2001:db8::1")), IpScope::Documentation);
        assert_eq!(ip_scope(ip("::ffff:10.0.0.1")), IpScope::Private);
        assert_eq!(ip_scope(ip("::")), IpScope::Reserved);
    }

    #[test]
    fn cidr_is_canonicalized() {
        assert_eq!(
            Cidr::parse(" 192.0.2.77/24 ").unwrap().to_string(),
            "192.0.2.0/24"
        );
        assert_eq!(
            Cidr::parse("2001:DB8:0:0:1::/48").unwrap().to_string(),
            "2001:db8::/48"
        );
        assert!(Cidr::parse("192.0.2.0/33").is_err());
        assert!(Cidr::parse("192.0.2.0").is_err());
        assert!(Cidr::parse("x/8").is_err());
        assert!(Cidr::parse("8.8.8.0/24").unwrap().contains(ip("8.8.8.8")));
        assert!(!Cidr::parse("8.8.8.0/24").unwrap().contains(ip("8.8.9.8")));
    }

    #[test]
    fn ranges_become_minimal_cidrs() {
        let one = range_to_cidrs(ip("8.8.8.0"), ip("8.8.8.255"));
        assert_eq!(one.len(), 1);
        assert_eq!(one[0].to_string(), "8.8.8.0/24");
        let two: Vec<String> = range_to_cidrs(ip("10.0.0.0"), ip("10.0.2.255"))
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(two, ["10.0.0.0/23", "10.0.2.0/24"]);
        let v6 = range_to_cidrs(
            ip("2001:4860::"),
            ip("2001:4860:ffff:ffff:ffff:ffff:ffff:ffff"),
        );
        assert_eq!(v6[0].to_string(), "2001:4860::/32");
        assert!(range_to_cidrs(ip("10.0.0.5"), ip("10.0.0.1")).is_empty());
        assert_eq!(
            range_to_cidrs(ip("0.0.0.0"), ip("255.255.255.255"))[0].to_string(),
            "0.0.0.0/0"
        );
    }

    #[test]
    fn asn_parsing_rejects_reserved_numbers() {
        assert_eq!(parse_asn("AS15169"), Ok(15_169));
        assert_eq!(parse_asn(" as13335 "), Ok(13_335));
        assert_eq!(parse_asn("3320"), Ok(3_320));
        assert_eq!(parse_asn("AS0"), Err(CanonicalError::InvalidAsn));
        assert_eq!(parse_asn("AS64512"), Err(CanonicalError::InvalidAsn));
        assert_eq!(parse_asn("AS4200000001"), Err(CanonicalError::InvalidAsn));
        assert_eq!(parse_asn("ASx"), Err(CanonicalError::InvalidAsn));
    }
}
