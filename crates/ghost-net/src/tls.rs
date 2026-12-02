//! Handshake TLS con un servidor para obtener la cadena de certificados que presenta.
//!
//! Es contacto directo con la infraestructura del objetivo: solo se usa si el perfil OPSEC lo
//! permite. Tras el handshake se cierra la conexión sin enviar ninguna petición de aplicación.
//!
//! La cadena se acepta siempre (interesa también un certificado caducado o autofirmado) y su
//! validez se evalúa aparte contra las raíces de Mozilla incluidas en el binario: el resultado
//! no depende del almacén del sistema ni provoca consultas de revocación a terceros.
//!
//! Igual que WHOIS, no puede pasar por el proxy HTTP: con proxy configurado se rechaza.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    CertificateError, ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme,
};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

use crate::client::{Net, sleep_or_cancel};
use crate::error::NetError;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);
const MIN_INTERVAL: Duration = Duration::from_secs(1);
/// Una cadena real tiene 2–4 certificados; más es anómalo y se recorta.
const MAX_CHAIN: usize = 10;

/// Almacén de confianza de referencia: el programa de CA de Mozilla.
pub const TRUST_STORE: &str = "Mozilla CA (webpki-root-certs)";

/// Resultado de validar la cadena presentada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TlsVerification {
    Trusted,
    /// `code`: `expired`, `not_yet_valid`, `name_mismatch`, `unknown_issuer`, `revoked`,
    /// `bad_signature`, `invalid`.
    Untrusted {
        code: &'static str,
        message: String,
    },
}

#[derive(Debug, Clone)]
pub struct TlsHandshake {
    pub host: String,
    pub ip: IpAddr,
    pub port: u16,
    /// `TLSv1.3`, `TLSv1.2`…
    pub protocol: String,
    pub cipher_suite: String,
    /// Certificados DER en el orden en que los envió el servidor (hoja primero).
    pub chain: Vec<Vec<u8>>,
    /// El servidor envió más certificados de los que se conservan.
    pub chain_truncated: bool,
    pub verification: TlsVerification,
    pub fetched_at: String,
}

static ROOTS: LazyLock<Arc<RootCertStore>> = LazyLock::new(|| {
    let mut roots = RootCertStore::empty();
    roots.add_parsable_certificates(webpki_root_certs::TLS_SERVER_ROOT_CERTS.iter().cloned());
    Arc::new(roots)
});

impl Net {
    /// Conecta a `ip:port`, negocia TLS con SNI `host` y devuelve la cadena presentada.
    pub async fn tls_handshake(
        &self,
        host: &str,
        ip: IpAddr,
        port: u16,
        cancel: &CancellationToken,
    ) -> Result<TlsHandshake, NetError> {
        if self.is_proxied() {
            return Err(NetError::ProxyUnsupported("La conexión TLS directa"));
        }
        let server_name = ServerName::try_from(host.to_owned())
            .map_err(|_| NetError::InvalidResponse(format!("nombre TLS no válido: {host}")))?;
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let inner =
            WebPkiServerVerifier::builder_with_provider(Arc::clone(&ROOTS), Arc::clone(&provider))
                .build()
                .map_err(|e| NetError::Config(format!("verificador TLS: {e}")))?;
        let recorder = Arc::new(Recorder {
            inner,
            result: Mutex::new(None),
        });
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| NetError::Config(format!("configuración TLS: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::clone(&recorder) as Arc<dyn ServerCertVerifier>)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(Arc::new(config));

        self.wait_turn("tls", MIN_INTERVAL, cancel).await?;
        let fetched_at = crate::now();
        let exchange = async {
            let tcp = tokio::time::timeout(
                CONNECT_TIMEOUT,
                TcpStream::connect(SocketAddr::new(ip, port)),
            )
            .await
            .map_err(|_| NetError::Timeout)?
            .map_err(|e| NetError::Connect(e.to_string()))?;
            let mut stream =
                tokio::time::timeout(HANDSHAKE_TIMEOUT, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| NetError::Timeout)?
                    .map_err(|e| NetError::Other(format!("handshake TLS fallido: {e}")))?;
            let (_, connection) = stream.get_ref();
            let mut chain: Vec<Vec<u8>> = connection
                .peer_certificates()
                .unwrap_or_default()
                .iter()
                .map(|c| c.as_ref().to_vec())
                .collect();
            let protocol = connection
                .protocol_version()
                .and_then(|v| v.as_str())
                .unwrap_or("desconocido")
                .replace("TLSv1_", "TLSv1.");
            let cipher_suite = connection
                .negotiated_cipher_suite()
                .and_then(|s| s.suite().as_str())
                .unwrap_or("desconocido")
                .to_owned();
            // Cierre ordenado; si el servidor ya cerró, no importa.
            let _ = tokio::time::timeout(Duration::from_secs(2), stream.shutdown()).await;
            if chain.is_empty() {
                return Err(NetError::InvalidResponse(
                    "el servidor no presentó ningún certificado".into(),
                ));
            }
            let chain_truncated = chain.len() > MAX_CHAIN;
            chain.truncate(MAX_CHAIN);
            Ok((chain, chain_truncated, protocol, cipher_suite))
        };
        let (chain, chain_truncated, protocol, cipher_suite) = tokio::select! {
            r = exchange => r?,
            r = sleep_or_cancel(Duration::MAX, cancel) => { r?; return Err(NetError::Cancelled) }
        };
        let verification = match recorder
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            Some(Ok(())) => TlsVerification::Trusted,
            Some(Err(error)) => untrusted(&error),
            None => TlsVerification::Untrusted {
                code: "invalid",
                message: "no se pudo evaluar la cadena".into(),
            },
        };
        Ok(TlsHandshake {
            host: host.to_owned(),
            ip,
            port,
            protocol,
            cipher_suite,
            chain,
            chain_truncated,
            verification,
            fetched_at,
        })
    }
}

fn untrusted(error: &rustls::Error) -> TlsVerification {
    let code = match error {
        rustls::Error::InvalidCertificate(cert) => match cert {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => "expired",
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                "not_yet_valid"
            }
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                "name_mismatch"
            }
            CertificateError::UnknownIssuer => "unknown_issuer",
            CertificateError::Revoked => "revoked",
            CertificateError::BadSignature => "bad_signature",
            _ => "invalid",
        },
        _ => "invalid",
    };
    TlsVerification::Untrusted {
        code,
        message: error.to_string(),
    }
}

/// Acepta cualquier cadena y guarda lo que habría dicho la validación real. Las firmas del
/// handshake sí se comprueban (prueban que el servidor posee la clave del certificado).
#[derive(Debug)]
struct Recorder {
    inner: Arc<WebPkiServerVerifier>,
    result: Mutex<Option<Result<(), rustls::Error>>>,
}

impl ServerCertVerifier for Recorder {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let result = self
            .inner
            .verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
            .map(|_| ());
        *self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(result);
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ghost_core::settings::NetworkSettings;

    #[test]
    fn mozilla_roots_are_bundled() {
        assert!(ROOTS.len() > 100);
    }

    #[tokio::test]
    async fn refuses_to_bypass_the_proxy() {
        let settings = NetworkSettings {
            proxy_url: Some("socks5h://127.0.0.1:9050".into()),
            ..Default::default()
        };
        let net = Net::new(&settings, "test").unwrap();
        let result = net
            .tls_handshake(
                "example.com",
                "192.0.2.1".parse().unwrap(),
                443,
                &CancellationToken::new(),
            )
            .await;
        assert!(matches!(result, Err(NetError::ProxyUnsupported(_))));
    }

    #[test]
    fn certificate_errors_have_stable_codes() {
        let expired = rustls::Error::InvalidCertificate(CertificateError::Expired);
        assert!(matches!(
            untrusted(&expired),
            TlsVerification::Untrusted {
                code: "expired",
                ..
            }
        ));
        let name = rustls::Error::InvalidCertificate(CertificateError::NotValidForName);
        assert!(matches!(
            untrusted(&name),
            TlsVerification::Untrusted {
                code: "name_mismatch",
                ..
            }
        ));
    }
}
