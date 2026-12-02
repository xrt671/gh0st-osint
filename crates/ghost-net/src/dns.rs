//! DNS sobre HTTPS (RFC 8484, formato `application/dns-message`).
//!
//! El transporte es el mismo cliente HTTP que el resto de GH0ST, así que las consultas DNS
//! respetan el proxy configurado y nunca viajan en claro.

use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio_util::sync::CancellationToken;

use crate::client::{Net, RequestSpec};
use crate::error::NetError;

const DNS_MESSAGE: &str = "application/dns-message";
const MAX_DNS_RESPONSE: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    A,
    Aaaa,
    Cname,
    Mx,
    Ns,
    Txt,
    /// Resolución inversa (`in-addr.arpa` / `ip6.arpa`).
    Ptr,
}

impl RecordKind {
    /// Tipos que se consultan para un dominio.
    pub const ALL: [Self; 6] = [
        Self::A,
        Self::Aaaa,
        Self::Cname,
        Self::Mx,
        Self::Ns,
        Self::Txt,
    ];

    const fn record_type(self) -> RecordType {
        match self {
            Self::A => RecordType::A,
            Self::Aaaa => RecordType::AAAA,
            Self::Cname => RecordType::CNAME,
            Self::Mx => RecordType::MX,
            Self::Ns => RecordType::NS,
            Self::Txt => RecordType::TXT,
            Self::Ptr => RecordType::PTR,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Ns => "NS",
            Self::Txt => "TXT",
            Self::Ptr => "PTR",
        }
    }
}

/// Registro de la respuesta, ya decodificado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRecord {
    /// Nombre propietario del registro (puede diferir del consultado si hay CNAME).
    pub owner: String,
    pub kind: RecordKind,
    pub ttl: u32,
    /// IP, nombre de destino (sin punto final) o texto.
    pub value: String,
    /// Prioridad (solo MX).
    pub preference: Option<u16>,
}

#[derive(Debug, Clone)]
pub struct DnsAnswer {
    pub query_name: String,
    pub kind: RecordKind,
    /// `NoError`, `NXDomain`, `ServFail`…
    pub response_code: String,
    pub records: Vec<DnsRecord>,
    /// Mensaje DNS original tal como lo devolvió el resolvedor.
    pub wire: Vec<u8>,
    pub fetched_at: String,
    pub resolver: &'static str,
}

impl DnsAnswer {
    pub fn is_nxdomain(&self) -> bool {
        self.response_code == ResponseCode::NXDomain.to_string()
    }
}

impl Net {
    pub async fn dns_query(
        &self,
        name: &str,
        kind: RecordKind,
        cancel: &CancellationToken,
    ) -> Result<DnsAnswer, NetError> {
        let fqdn = Name::from_ascii(format!("{name}."))
            .map_err(|e| NetError::InvalidResponse(format!("nombre DNS no válido: {e}")))?;
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(fqdn, kind.record_type()));
        let wire = message.to_vec().map_err(|e| {
            NetError::InvalidResponse(format!("no se pudo codificar la consulta: {e}"))
        })?;

        let endpoint = self.doh_endpoint();
        let spec = RequestSpec {
            accept: DNS_MESSAGE,
            body: Some((DNS_MESSAGE, wire)),
            max_bytes: MAX_DNS_RESPONSE,
            timeout: Duration::from_secs(10),
            retries: 2,
            ..RequestSpec::get("doh", endpoint)
        };
        let fetched = self.fetch(&spec, cancel).await?;
        let mut answer = decode(&fetched.body, name, kind)?;
        answer.fetched_at = fetched.fetched_at;
        answer.resolver = endpoint;
        Ok(answer)
    }
}

/// Decodifica la respuesta y extrae los registros del tipo pedido.
pub fn decode(wire: &[u8], query_name: &str, kind: RecordKind) -> Result<DnsAnswer, NetError> {
    let message = Message::from_vec(wire)
        .map_err(|e| NetError::InvalidResponse(format!("respuesta DNS no válida: {e}")))?;
    let records = message
        .answers
        .iter()
        .filter(|r| r.record_type() == kind.record_type())
        .filter_map(|record| {
            let (value, preference) = match &record.data {
                RData::A(a) => (a.0.to_string(), None),
                RData::AAAA(aaaa) => (aaaa.0.to_string(), None),
                RData::CNAME(cname) => (name_text(&cname.0), None),
                RData::NS(ns) => (name_text(&ns.0), None),
                RData::PTR(ptr) => (name_text(&ptr.0), None),
                RData::MX(mx) => (name_text(&mx.exchange), Some(mx.preference)),
                RData::TXT(txt) => (
                    txt.txt_data
                        .iter()
                        .map(|part| String::from_utf8_lossy(part))
                        .collect(),
                    None,
                ),
                _ => return None,
            };
            Some(DnsRecord {
                owner: name_text(&record.name),
                kind,
                ttl: record.ttl,
                value,
                preference,
            })
        })
        .collect();
    Ok(DnsAnswer {
        query_name: query_name.to_owned(),
        kind,
        response_code: message.metadata.response_code.to_string(),
        records,
        wire: wire.to_vec(),
        fetched_at: String::new(),
        resolver: "",
    })
}

fn name_text(name: &Name) -> String {
    name.to_ascii().trim_end_matches('.').to_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, MX, TXT};
    use hickory_proto::rr::{RData, Record};
    use std::net::Ipv4Addr;

    fn response(records: Vec<Record>, code: ResponseCode) -> Vec<u8> {
        let mut message = Message::new(0, MessageType::Response, OpCode::Query);
        message.metadata.response_code = code;
        message.answers = records;
        message.to_vec().unwrap()
    }

    fn name(s: &str) -> Name {
        Name::from_ascii(s).unwrap()
    }

    #[test]
    fn decodes_a_records_and_ignores_other_types() {
        let wire = response(
            vec![
                Record::from_rdata(
                    name("example.com."),
                    300,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, 1))),
                ),
                Record::from_rdata(
                    name("example.com."),
                    300,
                    RData::TXT(TXT::try_new(["x"].into_iter().map(str::as_bytes)).unwrap()),
                ),
            ],
            ResponseCode::NoError,
        );
        let answer = decode(&wire, "example.com", RecordKind::A).unwrap();
        assert_eq!(answer.records.len(), 1);
        assert_eq!(answer.records[0].value, "192.0.2.1");
        assert_eq!(answer.records[0].ttl, 300);
    }

    #[test]
    fn decodes_mx_with_preference_and_normalized_name() {
        let mx = MX::new(10, name("MAIL.Example.com."));
        let wire = response(
            vec![Record::from_rdata(name("example.com."), 60, RData::MX(mx))],
            ResponseCode::NoError,
        );
        let answer = decode(&wire, "example.com", RecordKind::Mx).unwrap();
        assert_eq!(answer.records[0].value, "mail.example.com");
        assert_eq!(answer.records[0].preference, Some(10));
    }

    #[test]
    fn joins_txt_character_strings() {
        let txt = TXT::try_new(["v=spf1 ", "-all"].into_iter().map(str::as_bytes)).unwrap();
        let wire = response(
            vec![Record::from_rdata(
                name("example.com."),
                60,
                RData::TXT(txt),
            )],
            ResponseCode::NoError,
        );
        let answer = decode(&wire, "example.com", RecordKind::Txt).unwrap();
        assert_eq!(answer.records[0].value, "v=spf1 -all");
    }

    #[test]
    fn reports_nxdomain() {
        let answer = decode(
            &response(vec![], ResponseCode::NXDomain),
            "nope.example",
            RecordKind::A,
        )
        .unwrap();
        assert!(answer.is_nxdomain());
        assert!(answer.records.is_empty());
    }

    #[test]
    fn rejects_garbage() {
        assert!(decode(b"not dns", "example.com", RecordKind::A).is_err());
    }
}
