//! The server side of TLS 1.3: one certificate with a P-256 or RSA key, X25519, P-256 or P-384 key exchange, the same
//! three cipher suites as the client. No client certificates, no session tickets, and no second chance for a
//! client whose first message has none of those key shares.

use super::*;

/// The secret key of the server's certificate.
enum Signer {
    P256([u8; 32]),
    Rsa(extras::rsa::PrivateKey),
}

impl Drop for Signer {
    fn drop(&mut self) {
        if let Signer::P256(secret) = self {
            secret.zeroize();
        }
    }
}

impl Signer {
    /// The signature scheme (ecdsa_secp256r1_sha256 or rsa_pss_rsae_sha256).
    fn scheme(&self) -> [u8; 2] {
        match self {
            Signer::P256(_) => [4, 3],
            Signer::Rsa(_) => [8, 4],
        }
    }

    fn sign(&self, message: &[u8]) -> Option<Vec<u8>> {
        match self {
            Signer::P256(secret) => extras::p256::sign(secret, message),
            Signer::Rsa(key) => key.sign_pss(extras::rsa::Hash::Sha256, message),
        }
    }
}

/// What a server answers with.
pub struct ServerConfig {
    /// The server's certificate first, then the authorities above it, as DER.
    pub chain: Vec<Vec<u8>>,
    signer: Signer,
    /// Application protocols accepted through ALPN, most wanted first.
    pub alpn: Vec<Vec<u8>>,
}

impl ServerConfig {
    /// From a PEM certificate chain and a PEM key: PKCS #8 P-256 or RSA, or PKCS #1 RSA. `None` when the key is
    /// in none of those forms, is not the certificate's, or there is no certificate.
    pub fn from_pem(certificates: &[u8], key: &[u8], alpn: &[&[u8]]) -> Option<ServerConfig> {
        let chain = x509::pem_certificates(certificates);
        let pkcs8 = x509::pem_blocks(key, "PRIVATE KEY");
        let signer = match pkcs8.first() {
            Some(der) => match extras::p256::from_pkcs8(der) {
                Some(secret) => Signer::P256(secret),
                None => Signer::Rsa(extras::rsa::PrivateKey::from_pkcs8(der)?),
            },
            None => {
                Signer::Rsa(extras::rsa::PrivateKey::from_pkcs1(x509::pem_blocks(key, "RSA PRIVATE KEY").first()?)?)
            }
        };
        // The key must be the certificate's, or every handshake would fail at the client.
        let matches = match (&Certificate::parse(chain.first()?).ok()?.key, &signer) {
            (sig::Key::Ec { curve: sig::Curve::P256, point }, Signer::P256(secret)) => {
                extras::p256::public_key(secret)?[..] == point[..]
            }
            (sig::Key::Rsa { n, e }, Signer::Rsa(key)) => {
                let strip = |v: &[u8]| v[v.iter().take_while(|b| **b == 0).count()..].to_vec();
                let (our_n, our_e) = key.public_parts();
                (strip(our_n), strip(our_e)) == (strip(n), strip(e))
            }
            _ => false,
        };
        matches.then(|| ServerConfig { chain, signer, alpn: alpn.iter().map(|p| p.to_vec()).collect() })
    }
}

/// What the server needs from a ClientHello.
struct Hello<'a> {
    session: &'a [u8],
    suite: Suite,
    /// The client's key share: the group (29 for X25519, 23 for P-256) and the key.
    share: (u16, &'a [u8]),
    alpn: Option<Vec<u8>>,
}

fn refuse(text: &str) -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, format!("the TLS client could not be served: {text}"))
}

fn client_hello<'a>(body: &'a [u8], config: &ServerConfig) -> io::Result<Hello<'a>> {
    let mut fields = Fields(body);
    fields.take(2 + 32)?;
    let session = fields.block(1)?;
    if session.len() > 32 {
        return Err(bad("the TLS client's session id is too long"));
    }
    let offered = fields.block(2)?;
    fields.block(1)?;
    let mut extensions = Fields(fields.block(2)?);
    fields.done()?;
    // This server's order of preference, not the client's.
    let order: [u16; 3] = if extras::aes::accelerated() { [0x1301, 0x1302, 0x1303] } else { [0x1303, 0x1301, 0x1302] };
    let id = order
        .into_iter()
        .find(|id| offered.as_chunks::<2>().0.iter().any(|c| *c == id.to_be_bytes()))
        .ok_or_else(|| refuse("no cipher suite in common"))?;
    let suite = *SUITES.iter().find(|s| s.id == id).expect("a suite of this file");
    let (mut modern, mut signs, mut share, mut alpn, mut asked_alpn) = (false, false, None, None, false);
    while !extensions.0.is_empty() {
        let (kind, mut value) = (extensions.u16()?, Fields(extensions.block(2)?));
        match kind {
            43 => modern = value.block(1)?.as_chunks::<2>().0.contains(&[3, 4]),
            13 => signs = value.block(2)?.as_chunks::<2>().0.contains(&config.signer.scheme()),
            51 => {
                let mut shares = Fields(value.block(2)?);
                while !shares.0.is_empty() {
                    let (group, key) = (shares.u16()?, shares.block(2)?);
                    // X25519 when the client sent it, P-256 next, P-384 last.
                    let rank = |group| [29, 23, 24].iter().position(|g| *g == group);
                    let better = Ephemeral::key_length(group) == Some(key.len())
                        && share.is_none_or(|(chosen, _)| rank(group) < rank(chosen));
                    if better {
                        share = Some((group, key));
                    }
                }
            }
            16 => {
                asked_alpn = true;
                let mut names = Fields(value.block(2)?);
                let mut theirs = Vec::new();
                while !names.0.is_empty() {
                    theirs.push(names.block(1)?);
                }
                alpn = config.alpn.iter().find(|ours| theirs.contains(&&ours[..])).cloned();
            }
            _ => {}
        }
    }
    if !modern {
        return Err(refuse("it does not speak TLS 1.3"));
    }
    if !signs {
        return Err(refuse("it does not accept the signature this server's key makes"));
    }
    if asked_alpn && alpn.is_none() && !config.alpn.is_empty() {
        return Err(refuse("no application protocol in common"));
    }
    Ok(Hello {
        session,
        suite,
        share: share.ok_or_else(|| refuse("it sent no X25519, P-256 or P-384 key share"))?,
        alpn,
    })
}

/// True when the first bytes of a connection are a ClientHello that offers TLS 1.3, so a server with two
/// implementations can pick one before reading anything. `seen` is what has arrived so far, unread; `None` means
/// more bytes are needed to tell.
pub fn speaks_tls13(seen: &[u8]) -> Option<bool> {
    if seen.len() < 5 {
        return None;
    }
    if seen[0] != HANDSHAKE || seen[1] != 3 {
        return Some(false);
    }
    let length = u16::from_be_bytes([seen[3], seen[4]]) as usize;
    if length > MAX_SEALED {
        return Some(false);
    }
    // A hello split over several records is left to the other implementation.
    let record = seen.get(5..5 + length)?;
    let parse = || -> io::Result<bool> {
        let mut fields = Fields(record);
        if fields.u8()? != 1 {
            return Ok(false);
        }
        let mut fields = Fields(fields.block(3)?);
        fields.take(2 + 32)?;
        fields.block(1)?;
        fields.block(2)?;
        fields.block(1)?;
        let mut extensions = Fields(fields.block(2)?);
        while !extensions.0.is_empty() {
            let (kind, mut value) = (extensions.u16()?, Fields(extensions.block(2)?));
            if kind == 43 {
                return Ok(value.block(1)?.as_chunks::<2>().0.contains(&[3, 4]));
            }
        }
        Ok(false)
    };
    Some(parse().unwrap_or(false))
}

/// Does the server's side of the handshake on an accepted `io` and returns the encrypted stream.
pub async fn accept<S: AsyncRead + AsyncWrite + Unpin>(io: S, config: &ServerConfig) -> io::Result<Stream<S>> {
    let mut wire = Wire { io, pending: Vec::new(), read: None, next_read: None };
    let mut transcript = Vec::new();
    let (kind, body) = wire.message(&mut transcript).await?;
    if kind != 1 {
        return Err(bad("the TLS client did not start with its hello"));
    }
    let hello = match client_hello(&body, config) {
        Ok(hello) => hello,
        Err(error) => {
            // handshake_failure, so the client knows it was refused and not cut off.
            let _ = wire.io.write_all(&[ALERT, 3, 3, 0, 2, 2, 40]).await;
            return Err(error);
        }
    };
    let (suite, hash) = (hello.suite, hello.suite.hash);

    // This side's half of the key exchange, on the curve the client chose.
    let mut random = [0u8; 32];
    extras::random::fill(&mut random).map_err(random_failed)?;
    let (ephemeral, ours) = Ephemeral::new(hello.share.0)?;
    let mut shared = ephemeral.agree(hello.share.1).ok_or_else(|| bad("the TLS client's key share is not valid"))?;
    drop(ephemeral);

    let mut message = vec![2];
    with_length(&mut message, 3, |out| {
        out.extend_from_slice(&[3, 3]);
        out.extend_from_slice(&random);
        with_length(out, 1, |out| out.extend_from_slice(hello.session));
        out.extend_from_slice(&suite.id.to_be_bytes());
        out.push(0);
        with_length(out, 2, |out| {
            out.extend_from_slice(&[0, 43, 0, 2, 3, 4, 0, 51]);
            with_length(out, 2, |out| {
                out.extend_from_slice(&hello.share.0.to_be_bytes());
                with_length(out, 2, |out| out.extend_from_slice(&ours));
            });
        });
    });
    transcript.extend_from_slice(&message);
    let mut out = vec![HANDSHAKE, 3, 3];
    with_length(&mut out, 2, |out| out.extend_from_slice(&message));
    out.extend_from_slice(&[CHANGE_CIPHER, 3, 3, 0, 1, 1]);

    let zeros = vec![0u8; hash.length()];
    let empty = hash.digest(&[]);
    let derive = |secret: &[u8], label: &str, transcript: &[u8]| {
        expand_label(hash, secret, label, &hash.digest(&[transcript]), hash.length())
    };
    let early = hash.hmac(&zeros, &[&zeros]);
    let mut handshake = hash.hmac(&expand_label(hash, &early, "derived", &empty, hash.length()), &[&shared]);
    shared.zeroize();
    let mut client_secret = derive(&handshake, "c hs traffic", &transcript);
    let mut server_secret = derive(&handshake, "s hs traffic", &transcript);
    let mut master = hash.hmac(&expand_label(hash, &handshake, "derived", &empty, hash.length()), &[&zeros]);
    handshake.zeroize();
    let mut write = Keys::new(suite, &server_secret);
    wire.read = Some(Keys::new(suite, &client_secret));

    // The encrypted flight: extensions, the certificate, a signature over everything so far, and Finished.
    let mut flight = Vec::new();
    let mut message = vec![8];
    with_length(&mut message, 3, |out| {
        with_length(out, 2, |out| {
            if let Some(name) = &hello.alpn {
                out.extend_from_slice(&[0, 16]);
                with_length(out, 2, |out| {
                    with_length(out, 2, |out| with_length(out, 1, |out| out.extend_from_slice(name)))
                });
            }
        })
    });
    flight.extend_from_slice(&message);
    let mut message = vec![11];
    with_length(&mut message, 3, |out| {
        out.push(0);
        with_length(out, 3, |out| {
            for certificate in &config.chain {
                with_length(out, 3, |out| out.extend_from_slice(certificate));
                out.extend_from_slice(&[0, 0]);
            }
        })
    });
    flight.extend_from_slice(&message);
    transcript.extend_from_slice(&flight);
    let mut signed = vec![0x20u8; 64];
    signed.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    signed.extend_from_slice(&hash.digest(&[&transcript]));
    let signature = config.signer.sign(&signed).ok_or_else(|| io::Error::other("the server's key could not sign"))?;
    let mut message = vec![15];
    with_length(&mut message, 3, |out| {
        out.extend_from_slice(&config.signer.scheme());
        with_length(out, 2, |out| out.extend_from_slice(&signature));
    });
    transcript.extend_from_slice(&message);
    flight.extend_from_slice(&message);
    let verify =
        hash.hmac(&expand_label(hash, &server_secret, "finished", &[], hash.length()), &[&hash.digest(&[&transcript])]);
    let mut message = vec![20];
    with_length(&mut message, 3, |out| out.extend_from_slice(&verify));
    transcript.extend_from_slice(&message);
    flight.extend_from_slice(&message);
    for part in flight.chunks(FRAGMENT) {
        write.seal(HANDSHAKE, part, &mut out);
    }
    wire.io.write_all(&out).await?;
    wire.io.flush().await?;
    let client_application = derive(&master, "c ap traffic", &transcript);
    let server_application = derive(&master, "s ap traffic", &transcript);
    master.zeroize();

    // The client's Finished, over everything up to the server's.
    let expected =
        hash.hmac(&expand_label(hash, &client_secret, "finished", &[], hash.length()), &[&hash.digest(&[&transcript])]);
    let (kind, body) = wire.message(&mut transcript).await?;
    if kind != 20 || !sig::same(&body, &expected) {
        return Err(bad("the TLS handshake was changed on the way"));
    }
    if !wire.pending.is_empty() {
        return Err(bad("the TLS client sent data before the handshake ended"));
    }
    client_secret.zeroize();
    server_secret.zeroize();
    Ok(Stream {
        io: wire.io,
        suite,
        read: Keys::new(suite, &client_application),
        write: Keys::new(suite, &server_application),
        read_secret: client_application,
        write_secret: server_application,
        incoming: Vec::new(),
        plain: Vec::new(),
        taken: 0,
        late: Vec::new(),
        outgoing: Vec::new(),
        sent: 0,
        closed: false,
        closing: false,
        alpn: hello.alpn,
        certificate: Vec::new(),
        resumption: Vec::new(),
        tickets: None,
    })
}
