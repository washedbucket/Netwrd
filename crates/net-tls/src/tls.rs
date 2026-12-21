//! TLS for clients and servers, on the TLS 1.3 (and, for old servers, 1.2) written in [`crate::tls13`]. Client
//! connections are checked against the operating system's root certificates (plus any a caller adds,
//! such as a self-signed local server's); servers take a PEM certificate chain and a P-256 or RSA key, and serve
//! clients that speak TLS 1.3.

use crate::stream::Stream;
use crate::tls13::x509::{Anchor, pem_certificates};
use anyhow::{Context, Result, bail};
use std::sync::{Arc, OnceLock};
use tokio::net::TcpStream;

pub use crate::tls13::Check;

/// What a server accepts connections with.
pub struct ServerSettings {
    own: crate::tls13::ServerConfig,
}

pub const HTTP1: &[u8] = b"http/1.1";

/// The operating system's roots, read once.
fn trusted() -> &'static [Anchor] {
    static ROOTS: OnceLock<Vec<Anchor>> = OnceLock::new();
    ROOTS.get_or_init(|| crate::system::roots().iter().filter_map(|der| Anchor::from_certificate(der).ok()).collect())
}

/// What a client connects with: the trusted roots, the protocols offered and the tickets kept for resuming.
#[derive(Clone)]
pub struct Client(Arc<crate::tls13::Config>);

fn client_from(extra: &[Vec<u8>], alpn: &[&[u8]], check: Check) -> Result<Client> {
    let mut anchors = trusted().to_vec();
    for certificate in extra {
        anchors.push(Anchor::from_certificate(certificate).map_err(|why| anyhow::anyhow!("{why}"))?);
    }
    Ok(Client(Arc::new(crate::tls13::Config {
        anchors: Arc::new(anchors),
        alpn: alpn.iter().map(|p| p.to_vec()).collect(),
        check,
        tickets: Default::default(),
    })))
}

/// A client that trusts the operating system's roots and `extra` (DER certificates), offering `alpn` in order.
pub fn client_with(extra: &[Vec<u8>], alpn: &[&[u8]]) -> Result<Client> {
    client_from(extra, alpn, Check::Full)
}

/// A client checking the server as `check` says, against those roots and `CASCADE_EXTRA_CA`.
pub fn client_checking(check: Check, alpn: &[&[u8]]) -> Result<Client> {
    client_from(&extra_roots(), alpn, check)
}

/// The shared client: the built-in roots (and `CASCADE_EXTRA_CA`), HTTP/1.1.
pub fn client() -> Client {
    static CLIENT: OnceLock<Client> = OnceLock::new();
    CLIENT
        .get_or_init(|| {
            client_with(&extra_roots(), &[HTTP1])
                .or_else(|_| client_with(&[], &[HTTP1]))
                .expect("the built-in TLS configuration is valid")
        })
        .clone()
}

/// Extra roots from the PEM file named by `CASCADE_EXTRA_CA`, for networks whose proxy re-signs HTTPS (company
/// proxies, sandboxes). Unset, unreadable or empty means none.
fn extra_roots() -> Vec<Vec<u8>> {
    let Some(path) = std::env::var_os("CASCADE_EXTRA_CA") else { return Vec::new() };
    match std::fs::read(&path).map_err(anyhow::Error::from).and_then(|pem| certificates(&pem)) {
        Ok(found) => found,
        Err(error) => {
            eprintln!("CASCADE_EXTRA_CA={} was not used: {error:#}", std::path::Path::new(&path).display());
            Vec::new()
        }
    }
}

/// Certificates (DER) from PEM text (one or more `BEGIN CERTIFICATE` blocks).
pub fn certificates(pem: &[u8]) -> Result<Vec<Vec<u8>>> {
    let certs = pem_certificates(pem);
    if certs.is_empty() {
        bail!("the certificate file holds no certificate");
    }
    Ok(certs)
}

/// Starts TLS on a connected socket, checking the certificate for `host` as the client says.
pub async fn connect(tcp: TcpStream, host: &str, client: &Client) -> Result<Stream> {
    let stream =
        crate::tls13::connect(tcp, host, &client.0).await.with_context(|| format!("TLS with {host} failed"))?;
    Ok(Stream::Own(Box::new(stream)))
}

/// TLS over any connected stream, such as a database driver's socket.
pub async fn connect_over<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    io: S,
    host: &str,
    client: &Client,
) -> std::io::Result<crate::tls13::Stream<S>> {
    crate::tls13::connect(io, host, &client.0).await
}

/// A server configuration from a PEM certificate chain and a PEM private key (PKCS#8 P-256 or RSA, or PKCS#1 RSA).
pub fn server_config(cert_pem: &[u8], key_pem: &[u8], alpn: &[&[u8]]) -> Result<Arc<ServerSettings>> {
    certificates(cert_pem)?;
    let own = crate::tls13::ServerConfig::from_pem(cert_pem, key_pem, alpn)
        .context("the private key is not a P-256 or RSA key in PKCS#8 or PKCS#1 form, or is not the certificate's")?;
    Ok(Arc::new(ServerSettings { own }))
}

/// Accepts TLS on a socket a server took. Clients without TLS 1.3 are refused with an alert.
pub async fn accept(tcp: TcpStream, config: Arc<ServerSettings>) -> Result<Stream> {
    Ok(Stream::Own(Box::new(crate::tls13::accept(tcp, &config.own).await.context("the TLS handshake failed")?)))
}

/// A self-signed certificate for a server on this computer or the local network: a fresh P-256 key, the names and
/// addresses it answers to as subject alternative names, valid from a day ago for 825 days (the longest clients
/// accept). Returns the certificate and the PKCS#8 key as PEM, and the certificate's SHA-256 fingerprint as clients
/// show it (colon-separated hex), which is what a phone or a script pins instead of trusting a public authority.
/// Written with the P-256 of `extras` and a few lines of DER, so no certificate crate is needed.
pub fn self_signed(
    common_name: &str,
    dns_names: &[&str],
    addresses: &[std::net::IpAddr],
) -> Result<(String, String, String)> {
    let random = |_| anyhow::anyhow!("the operating system random source failed");
    let (secret, public) = extras::p256::generate().map_err(random)?;
    let secret = extras::zeroize::Zeroizing::new(secret);
    let mut serial = [0u8; 16];
    extras::random::fill(&mut serial).map_err(random)?;
    serial[0] &= 0x7f;
    serial[0] |= 0x01;
    let now = chrono::Utc::now();
    let time = |t: chrono::DateTime<chrono::Utc>| der::tlv(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes());
    let validity = der::seq(&[time(now - chrono::Duration::days(1)), time(now + chrono::Duration::days(825))]);
    let name =
        der::seq(&[der::tlv(0x31, &der::seq(&[der::oid(&[2, 5, 4, 3]), der::tlv(0x0c, common_name.as_bytes())]))]);
    let ecdsa_sha256 = der::seq(&[der::oid(&[1, 2, 840, 10045, 4, 3, 2])]);
    let key_info = der::seq(&[
        der::seq(&[der::oid(&[1, 2, 840, 10045, 2, 1]), der::oid(&[1, 2, 840, 10045, 3, 1, 7])]),
        der::bits(&public),
    ]);
    let mut alternatives: Vec<Vec<u8>> = dns_names.iter().map(|n| der::tlv(0x82, n.as_bytes())).collect();
    for address in addresses {
        let octets = match address {
            std::net::IpAddr::V4(v) => v.octets().to_vec(),
            std::net::IpAddr::V6(v) => v.octets().to_vec(),
        };
        alternatives.push(der::tlv(0x87, &octets));
    }
    let san = der::seq(&[der::oid(&[2, 5, 29, 17]), der::tlv(0x04, &der::seq(&alternatives))]);
    // basicConstraints, critical, not a certificate authority.
    let basic = der::seq(&[der::oid(&[2, 5, 29, 19]), der::tlv(0x01, &[0xff]), der::tlv(0x04, &der::seq(&[]))]);
    let extensions = der::tlv(0xa3, &der::seq(&[san, basic]));
    let tbs = der::seq(&[
        der::tlv(0xa0, &der::tlv(0x02, &[2])),
        der::tlv(0x02, &serial),
        ecdsa_sha256.clone(),
        name.clone(),
        validity,
        name,
        key_info,
        extensions,
    ]);
    let signature = extras::p256::sign(&secret, &tbs).context("the certificate could not be signed")?;
    let certificate = der::seq(&[tbs, ecdsa_sha256, der::bits(&signature)]);
    let fingerprint = <extras::sha2::Sha256 as extras::sha2::Digest>::digest(&certificate)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let key = extras::zeroize::Zeroizing::new(
        extras::p256::to_pkcs8(&secret).context("the generated key could not be written")?,
    );
    Ok((pem("CERTIFICATE", &certificate), pem("PRIVATE KEY", &key), fingerprint))
}

fn pem(label: &str, der: &[u8]) -> String {
    let text = extras::encoding::base64(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for line in text.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// The few DER encodings a certificate needs.
mod der {
    pub fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = value.len();
        if len < 0x80 {
            out.push(len as u8);
        } else {
            let bytes: Vec<u8> = len.to_be_bytes().iter().copied().skip_while(|b| *b == 0).collect();
            out.push(0x80 | bytes.len() as u8);
            out.extend(bytes);
        }
        out.extend_from_slice(value);
        out
    }

    pub fn seq(items: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &items.concat())
    }

    /// A BIT STRING with no unused bits.
    pub fn bits(value: &[u8]) -> Vec<u8> {
        let mut body = vec![0];
        body.extend_from_slice(value);
        tlv(0x03, &body)
    }

    pub fn oid(arcs: &[u64]) -> Vec<u8> {
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut chunk = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                chunk.push(0x80 | (rest & 0x7f) as u8);
                rest >>= 7;
            }
            chunk.reverse();
            body.extend(chunk);
        }
        tlv(0x06, &body)
    }
}
