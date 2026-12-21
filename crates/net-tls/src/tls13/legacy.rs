//! TLS 1.2 (RFC 5246) for servers that have nothing newer, cut down to what is still sound: key exchange with a
//! fresh X25519, P-256 or P-384 key signed by the server's certificate (so a stolen certificate key does not open old
//! sessions), and AES-GCM or ChaCha20-Poly1305 records. No RSA key exchange, no CBC, no renegotiation, no
//! resumption.

use super::*;

/// What a TLS 1.2 ServerHello settled.
pub(super) struct Hello {
    pub random: [u8; 32],
    pub cipher: Cipher,
    pub hash: Hash,
    /// True when the suite wants an RSA certificate, false for ECDSA.
    pub rsa: bool,
    /// The extended master secret of RFC 7627.
    pub extended: bool,
    pub alpn: Option<Vec<u8>>,
}

/// The cipher, the hash and the certificate kind of the TLS 1.2 suites the client offers.
pub(super) fn suite(id: u16) -> Option<(Cipher, Hash, bool)> {
    Some(match id {
        0xc02b => (Cipher::Aes128, Hash::Sha256, false),
        0xc02c => (Cipher::Aes256, Hash::Sha384, false),
        0xc02f => (Cipher::Aes128, Hash::Sha256, true),
        0xc030 => (Cipher::Aes256, Hash::Sha384, true),
        0xcca8 => (Cipher::ChaCha, Hash::Sha256, true),
        0xcca9 => (Cipher::ChaCha, Hash::Sha256, false),
        _ => return None,
    })
}

/// The pseudorandom function of TLS 1.2: `length` bytes from a secret, a label and a seed.
fn prf(hash: Hash, secret: &[u8], label: &str, seed: &[u8], length: usize) -> Vec<u8> {
    let label = label.as_bytes();
    let mut link = hash.hmac(secret, &[label, seed]);
    let mut out = Vec::with_capacity(length + hash.length());
    while out.len() < length {
        out.extend_from_slice(&hash.hmac(secret, &[&link, label, seed]));
        link = hash.hmac(secret, &[&link]);
    }
    out.truncate(length);
    out
}

/// The rest of the handshake after a TLS 1.2 ServerHello.
pub(super) async fn finish<S: AsyncRead + AsyncWrite + Unpin>(
    mut wire: Wire<S>,
    mut transcript: Vec<u8>,
    host: &Host,
    config: &Config,
    client_random: &[u8; 32],
    ephemeral: Ephemeral,
    hello: Hello,
) -> io::Result<Stream<S>> {
    let hash = hello.hash;
    // The server's fresh key, signed with its certificate together with both randoms.
    let (kind, body) = wire.message(&mut transcript).await?;
    if kind != 11 {
        return Err(bad("the TLS server did not send its certificate"));
    }
    let mut fields = Fields(&body);
    let mut entries = Fields(fields.block(3)?);
    fields.done()?;
    let mut chain = Vec::new();
    while !entries.0.is_empty() {
        chain.push(entries.block(3)?);
    }
    let parsed: Vec<Certificate<'_>> =
        chain.iter().map(|der| Certificate::parse(der)).collect::<Result<_, _>>().map_err(bad)?;
    let leaf = parsed.first().ok_or_else(|| bad("the TLS server sent no certificate"))?;
    if config.check != Check::Nothing {
        x509::verify_chain(&parsed, &config.anchors, now()).map_err(bad)?;
    }
    if config.check == Check::Full && !leaf.names(host) {
        return Err(bad("the server's certificate is for another name"));
    }
    if matches!(leaf.key, sig::Key::Rsa { .. }) != hello.rsa {
        return Err(bad("the TLS server's certificate does not fit the cipher suite it chose"));
    }

    let (kind, body) = wire.message(&mut transcript).await?;
    if kind != 12 {
        return Err(bad("the TLS server did not send its key exchange"));
    }
    let mut fields = Fields(&body);
    if fields.u8()? != 3 {
        return Err(bad("the TLS server's key exchange is not on a named curve"));
    }
    let group = fields.u16()?;
    let their_key = fields.block(1)?;
    let parameters = &body[..body.len() - fields.0.len()];
    let scheme = match fields.u16()? {
        0x0401 => Scheme::RsaPkcs1(Hash::Sha256),
        0x0501 => Scheme::RsaPkcs1(Hash::Sha384),
        0x0601 => Scheme::RsaPkcs1(Hash::Sha512),
        0x0804 => Scheme::RsaPss(Hash::Sha256),
        0x0805 => Scheme::RsaPss(Hash::Sha384),
        0x0806 => Scheme::RsaPss(Hash::Sha512),
        0x0403 => Scheme::Ecdsa(Hash::Sha256),
        0x0503 => Scheme::Ecdsa(Hash::Sha384),
        0x0603 => Scheme::Ecdsa(Hash::Sha512),
        _ => return Err(bad("the TLS server signed its key exchange with a scheme that was not offered")),
    };
    let signature = fields.block(2)?;
    fields.done()?;
    let signed = [&client_random[..], &hello.random, parameters].concat();
    sig::verify(&leaf.key, scheme, &signed, signature)
        .map_err(|why| bad(format!("the TLS server could not prove it holds its certificate's key: {why}")))?;
    let certificate = chain[0].to_vec();

    let (mut kind, mut body) = wire.message(&mut transcript).await?;
    let asked_for_certificate = kind == 13;
    if asked_for_certificate {
        (kind, body) = wire.message(&mut transcript).await?;
    }
    if kind != 14 || !body.is_empty() {
        return Err(bad("the TLS server did not end its hello"));
    }

    // This side's half of the key exchange, on the server's curve.
    let invalid = || bad("the TLS server's key share is not valid");
    let (ephemeral, ours) = if group == 29 {
        let ours = x25519::public_key(ephemeral.secret[..].try_into().expect("32 bytes")).to_vec();
        (ephemeral, ours)
    } else if Ephemeral::key_length(group).is_some() {
        Ephemeral::new(group)?
    } else {
        return Err(bad("the TLS server chose a curve that was not offered"));
    };
    let mut shared = ephemeral.agree(their_key).ok_or_else(invalid)?;
    drop(ephemeral);
    let mut out = Vec::new();
    let mut plain = Vec::new();
    if asked_for_certificate {
        // No client certificate: an empty list, and the server decides.
        plain.extend_from_slice(&[11, 0, 0, 3, 0, 0, 0]);
    }
    plain.push(16);
    with_length(&mut plain, 3, |m| with_length(m, 1, |m| m.extend_from_slice(&ours)));
    transcript.extend_from_slice(&plain);
    with_length_record(&mut out, &plain);
    out.extend_from_slice(&[CHANGE_CIPHER, 3, 3, 0, 1, 1]);

    let mut master = if hello.extended {
        prf(hash, &shared, "extended master secret", &hash.digest(&[&transcript]), 48)
    } else {
        prf(hash, &shared, "master secret", &[&client_random[..], &hello.random].concat(), 48)
    };
    shared.zeroize();
    let (key_length, fixed) = match hello.cipher {
        Cipher::Aes128 => (16, 4),
        Cipher::Aes256 => (32, 4),
        Cipher::ChaCha => (32, 12),
    };
    let mut block =
        prf(hash, &master, "key expansion", &[&hello.random[..], client_random].concat(), 2 * key_length + 2 * fixed);
    let (client_key, rest) = block.split_at(key_length);
    let (server_key, rest) = rest.split_at(key_length);
    let (client_fixed, server_fixed) = rest.split_at(fixed);
    let mut write = Keys::legacy(hello.cipher, client_key, client_fixed);
    wire.next_read = Some(Keys::legacy(hello.cipher, server_key, server_fixed));
    block.zeroize();

    let mut message = vec![20, 0, 0, 12];
    message.extend_from_slice(&prf(hash, &master, "client finished", &hash.digest(&[&transcript]), 12));
    transcript.extend_from_slice(&message);
    write.seal(HANDSHAKE, &message, &mut out);
    wire.io.write_all(&out).await?;
    wire.io.flush().await?;

    let expected = prf(hash, &master, "server finished", &hash.digest(&[&transcript]), 12);
    master.zeroize();
    let (kind, body) = wire.message(&mut transcript).await?;
    // The server's Finished only counts when it came under the new keys.
    if kind != 20 || wire.read.is_none() || !sig::same(&body, &expected) {
        return Err(bad("the TLS handshake was changed on the way"));
    }
    if !wire.pending.is_empty() {
        return Err(bad("the TLS server sent data before the handshake ended"));
    }
    Ok(Stream {
        io: wire.io,
        suite: Suite { id: 0, cipher: hello.cipher, hash },
        read: wire.read.take().expect("checked above"),
        write,
        read_secret: Vec::new(),
        write_secret: Vec::new(),
        incoming: Vec::new(),
        plain: Vec::new(),
        taken: 0,
        late: Vec::new(),
        outgoing: Vec::new(),
        sent: 0,
        closed: false,
        closing: false,
        alpn: hello.alpn,
        certificate,
        resumption: Vec::new(),
        tickets: None,
    })
}

/// Appends handshake bytes as one plain record.
fn with_length_record(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&[HANDSHAKE, 3, 3]);
    with_length(out, 2, |out| out.extend_from_slice(data));
}
