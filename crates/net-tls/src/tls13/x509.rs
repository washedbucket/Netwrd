//! Reading X.509 certificates (RFC 5280) and deciding whether a server's chain leads to a trusted root and names
//! the host. Everything is parsed strictly: a length that does not add up, an unknown critical extension or an
//! algorithm this file does not know ends the handshake instead of being guessed at.

use super::sig::{self, Curve, Hash, Key, Scheme};

/// One DER element with the expected tag: its contents and what follows it. Only definite lengths in their
/// shortest form are accepted.
pub fn element(data: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, content, rest) = any(data)?;
    (found == tag).then_some((content, rest))
}

/// The next DER element whatever its tag: the tag, the contents and what follows.
fn any(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, after) = data.split_first()?;
    let (&first, after) = after.split_first()?;
    let (length, after) = if first < 0x80 {
        (first as usize, after)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || after.len() < count || after[0] == 0 {
            return None;
        }
        let length = after[..count].iter().fold(0usize, |total, byte| (total << 8) | *byte as usize);
        if length < 0x80 {
            return None;
        }
        (length, &after[count..])
    };
    (after.len() >= length).then(|| (tag, &after[..length], &after[length..]))
}

const RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];
const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
const ANY_PURPOSE: &[u8] = &[0x55, 0x1d, 0x25, 0x00];

/// The signature scheme an AlgorithmIdentifier names, for the ones certificates on the web use.
fn scheme(algorithm: &[u8]) -> Option<Scheme> {
    let (oid, _) = element(algorithm, 0x06)?;
    Some(match oid {
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b] => Scheme::RsaPkcs1(Hash::Sha256),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c] => Scheme::RsaPkcs1(Hash::Sha384),
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d] => Scheme::RsaPkcs1(Hash::Sha512),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02] => Scheme::Ecdsa(Hash::Sha256),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03] => Scheme::Ecdsa(Hash::Sha384),
        [0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x04] => Scheme::Ecdsa(Hash::Sha512),
        _ => return None,
    })
}

/// A BIT STRING's bytes, when no bits of the last one are unused.
fn bit_string(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (content, rest) = element(data, 0x03)?;
    let (&unused, bytes) = content.split_first()?;
    (unused == 0).then_some((bytes, rest))
}

/// A positive INTEGER's bytes without the sign byte.
fn positive(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let (content, rest) = element(data, 0x02)?;
    match content {
        [first, ..] if *first < 0x80 => Some((content, rest)),
        _ => None,
    }
}

/// The public key in the contents of a SubjectPublicKeyInfo.
pub fn public_key(info: &[u8]) -> Result<Key, &'static str> {
    const BAD: &str = "a certificate's public key could not be read";
    let (algorithm, rest) = element(info, 0x30).ok_or(BAD)?;
    let (bits, _) = bit_string(rest).ok_or(BAD)?;
    let (oid, parameters) = element(algorithm, 0x06).ok_or(BAD)?;
    if oid == RSA {
        let (numbers, _) = element(bits, 0x30).ok_or(BAD)?;
        let (n, rest) = positive(numbers).ok_or(BAD)?;
        let (e, _) = positive(rest).ok_or(BAD)?;
        Ok(Key::Rsa { n: n.to_vec(), e: e.to_vec() })
    } else if oid == EC {
        let curve = match element(parameters, 0x06).ok_or(BAD)?.0 {
            name if name == P256 => Curve::P256,
            name if name == P384 => Curve::P384,
            _ => return Err("a certificate uses an elliptic curve other than P-256 and P-384"),
        };
        Ok(Key::Ec { curve, point: bits.to_vec() })
    } else {
        Err("a certificate uses a key type other than RSA and ECDSA")
    }
}

/// What the checks need from one certificate. Slices point into the certificate's own bytes.
pub struct Certificate<'a> {
    /// The signed part, exactly as it was signed.
    signed: &'a [u8],
    scheme: Scheme,
    signature: &'a [u8],
    /// The contents of the issuer and subject names, compared byte for byte as RFC 5280 allows.
    issuer: &'a [u8],
    subject: &'a [u8],
    not_before: i64,
    not_after: i64,
    pub key: Key,
    authority: bool,
    path_length: Option<u32>,
    may_sign_certificates: bool,
    for_servers: bool,
    /// Name constraints (RFC 5280 section 4.2.1.10): (GeneralName tag, value) of the permitted and excluded
    /// subtrees. Only DNS names, IP addresses and directory names are applied; the rest cannot name a server.
    permitted: Vec<(u8, &'a [u8])>,
    excluded: Vec<(u8, &'a [u8])>,
    dns_names: Vec<&'a [u8]>,
    addresses: Vec<&'a [u8]>,
}

/// Days from 1970-01-01 to a date of the Gregorian calendar.
fn days(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year - era * 400;
    let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
    era * 146097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719468
}

/// A UTCTime or GeneralizedTime ending in Z, as seconds since 1970.
fn time(data: &[u8]) -> Option<(i64, &[u8])> {
    let (tag, text, rest) = any(data)?;
    let digits = match (tag, text.len()) {
        (0x17, 13) | (0x18, 15) => &text[..text.len() - 1],
        _ => return None,
    };
    if text[text.len() - 1] != b'Z' || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let number = |range: std::ops::Range<usize>| digits[range].iter().fold(0i64, |n, d| n * 10 + (d - b'0') as i64);
    let (year, at) = if tag == 0x17 {
        let short = number(0..2);
        (if short >= 50 { 1900 + short } else { 2000 + short }, 2)
    } else {
        (number(0..4), 4)
    };
    let (month, day, hour, minute, second) = (
        number(at..at + 2),
        number(at + 2..at + 4),
        number(at + 4..at + 6),
        number(at + 6..at + 8),
        number(at + 8..at + 10),
    );
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    Some((days(year, month, day) * 86400 + hour * 3600 + minute * 60 + second, rest))
}

impl<'a> Certificate<'a> {
    pub fn parse(der: &'a [u8]) -> Result<Self, &'static str> {
        const BAD: &str = "a certificate could not be read";
        let (body, after) = element(der, 0x30).ok_or(BAD)?;
        if !after.is_empty() {
            return Err(BAD);
        }
        let (tbs, rest) = element(body, 0x30).ok_or(BAD)?;
        let signed = &body[..body.len() - rest.len()];
        let (outer_algorithm, rest) = element(rest, 0x30).ok_or(BAD)?;
        let (signature, rest) = bit_string(rest).ok_or(BAD)?;
        if !rest.is_empty() {
            return Err(BAD);
        }
        // Version 3 is the only one with extensions, and every certificate in use has them.
        let (version, rest) = element(tbs, 0xa0).ok_or("a certificate is older than X.509 version 3")?;
        if version != [0x02, 0x01, 0x02] {
            return Err("a certificate is older than X.509 version 3");
        }
        let (_serial, rest) = element(rest, 0x02).ok_or(BAD)?;
        let (inner_algorithm, rest) = element(rest, 0x30).ok_or(BAD)?;
        // The algorithm is named twice; only the outer one is unsigned, so they must agree.
        if inner_algorithm != outer_algorithm {
            return Err(BAD);
        }
        let scheme = scheme(outer_algorithm)
            .ok_or("a certificate is signed with an algorithm that is not accepted (SHA-1, RSA-PSS or unknown)")?;
        let (issuer, rest) = element(rest, 0x30).ok_or(BAD)?;
        let (validity, rest) = element(rest, 0x30).ok_or(BAD)?;
        let (not_before, validity) = time(validity).ok_or(BAD)?;
        let (not_after, _) = time(validity).ok_or(BAD)?;
        let (subject, rest) = element(rest, 0x30).ok_or(BAD)?;
        let (info, mut rest) = element(rest, 0x30).ok_or(BAD)?;
        let key = public_key(info)?;
        let mut certificate = Certificate {
            signed,
            scheme,
            signature,
            issuer,
            subject,
            not_before,
            not_after,
            key,
            authority: false,
            path_length: None,
            may_sign_certificates: true,
            for_servers: true,
            permitted: Vec::new(),
            excluded: Vec::new(),
            dns_names: Vec::new(),
            addresses: Vec::new(),
        };
        // The two unique identifiers nobody uses, then the extensions.
        for tag in [0x81, 0xa1, 0x82, 0xa2] {
            if let Some((_, after)) = element(rest, tag) {
                rest = after;
            }
        }
        if rest.is_empty() {
            return Ok(certificate);
        }
        let (wrapped, after) = element(rest, 0xa3).ok_or(BAD)?;
        let (mut extensions, after_list) = element(wrapped, 0x30).ok_or(BAD)?;
        if !after.is_empty() || !after_list.is_empty() {
            return Err(BAD);
        }
        while !extensions.is_empty() {
            let (extension, next) = element(extensions, 0x30).ok_or(BAD)?;
            extensions = next;
            let (oid, rest) = element(extension, 0x06).ok_or(BAD)?;
            let (critical, rest) = match element(rest, 0x01) {
                Some((flag, rest)) => (flag == [0xff], rest),
                None => (false, rest),
            };
            let (value, _) = element(rest, 0x04).ok_or(BAD)?;
            match oid {
                // keyUsage: bit 5 is keyCertSign.
                [0x55, 0x1d, 0x0f] => {
                    let (bits, _) = element(value, 0x03).ok_or(BAD)?;
                    certificate.may_sign_certificates = bits.get(1).is_some_and(|b| b & 0x04 != 0);
                }
                // subjectAltName: dNSName [2] and iPAddress [7].
                [0x55, 0x1d, 0x11] => {
                    let (mut names, _) = element(value, 0x30).ok_or(BAD)?;
                    while !names.is_empty() {
                        let (tag, name, next) = any(names).ok_or(BAD)?;
                        names = next;
                        match tag {
                            0x82 => certificate.dns_names.push(name),
                            0x87 => certificate.addresses.push(name),
                            _ => {}
                        }
                    }
                }
                // basicConstraints: SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }.
                [0x55, 0x1d, 0x13] => {
                    let (fields, _) = element(value, 0x30).ok_or(BAD)?;
                    let fields = match element(fields, 0x01) {
                        Some((flag, rest)) => {
                            certificate.authority = flag == [0xff];
                            rest
                        }
                        None => fields,
                    };
                    if let Some((length, _)) = positive(fields) {
                        certificate.path_length =
                            Some(length.iter().fold(0u32, |n, b| n.saturating_mul(256).saturating_add(*b as u32)));
                    }
                }
                // nameConstraints: SEQUENCE { permitted [0] OPTIONAL, excluded [1] OPTIONAL }, each a SEQUENCE OF
                // GeneralSubtree { base GeneralName, minimum [0] DEFAULT 0, maximum [1] OPTIONAL }.
                [0x55, 0x1d, 0x1e] => {
                    let (mut lists, _) = element(value, 0x30).ok_or(BAD)?;
                    while !lists.is_empty() {
                        let (tag, mut subtrees, next) = any(lists).ok_or(BAD)?;
                        lists = next;
                        let list = match tag {
                            0xa0 => &mut certificate.permitted,
                            0xa1 => &mut certificate.excluded,
                            _ => return Err(BAD),
                        };
                        while !subtrees.is_empty() {
                            let (subtree, next) = element(subtrees, 0x30).ok_or(BAD)?;
                            subtrees = next;
                            let (tag, base, rest) = any(subtree).ok_or(BAD)?;
                            if !rest.is_empty() {
                                return Err("a certificate's name constraint has a minimum or maximum");
                            }
                            match tag {
                                0x82 | 0x87 => list.push((tag, base)),
                                0xa4 => list.push((tag, element(base, 0x30).ok_or(BAD)?.0)),
                                // E-mail addresses and URIs.
                                0x81 | 0x86 => {}
                                _ => return Err("a certificate's name constraint is of a kind that is not supported"),
                            }
                        }
                    }
                }
                // extendedKeyUsage: when present, it must allow servers.
                [0x55, 0x1d, 0x25] => {
                    let (mut purposes, _) = element(value, 0x30).ok_or(BAD)?;
                    certificate.for_servers = false;
                    while !purposes.is_empty() {
                        let (purpose, next) = element(purposes, 0x06).ok_or(BAD)?;
                        purposes = next;
                        certificate.for_servers |= purpose == SERVER_AUTH || purpose == ANY_PURPOSE;
                    }
                }
                // Policies say under what rules a certificate was issued; nothing here depends on them.
                [0x55, 0x1d, 0x20] | [0x55, 0x1d, 0x21] | [0x55, 0x1d, 0x24] | [0x55, 0x1d, 0x36] => {}
                _ if critical => return Err("a certificate has a critical extension that is not understood"),
                _ => {}
            }
        }
        Ok(certificate)
    }

    fn valid_at(&self, now: i64) -> Result<(), &'static str> {
        if now < self.not_before {
            Err("a certificate is not valid yet (is this computer's clock right?)")
        } else if now > self.not_after {
            Err("a certificate has expired")
        } else {
            Ok(())
        }
    }

    /// True when the certificate names `host`: a DNS name (one `*` may stand for the whole first label) or an
    /// IP address, from the subject alternative names only.
    pub fn names(&self, host: &Host) -> bool {
        match host {
            Host::Address(bytes) => self.addresses.iter().any(|a| a == bytes),
            Host::Name(name) => {
                let name = name.trim_end_matches('.').as_bytes();
                self.dns_names.iter().any(|pattern| match pattern.strip_prefix(b"*.") {
                    Some(parent) => name.iter().position(|b| *b == b'.').is_some_and(|dot| {
                        dot > 0 && parent.contains(&b'.') && name[dot + 1..].eq_ignore_ascii_case(parent)
                    }),
                    None => name.eq_ignore_ascii_case(pattern),
                })
            }
        }
    }
}

/// True when DNS name `name` is inside the subtree `base`: equal to it or below it ("example.com" holds
/// "www.example.com"; ".example.com" holds only names below it; "" holds everything).
fn dns_within(name: &[u8], base: &[u8]) -> bool {
    let name = name.to_ascii_lowercase();
    let base = base.to_ascii_lowercase();
    if base.is_empty() {
        return true;
    }
    if base[0] == b'.' {
        return name.len() > base.len() && name.ends_with(&base);
    }
    name == base || (name.len() > base.len() && name.ends_with(&base) && name[name.len() - base.len() - 1] == b'.')
}

impl Certificate<'_> {
    /// Checks that `below` (a certificate further down the path) keeps to this authority's name constraints.
    fn allows(&self, below: &Certificate<'_>) -> Result<(), &'static str> {
        const OUTSIDE: &str = "a certificate names something its authority may not issue for";
        for (tag, names) in [(0x82, &below.dns_names), (0x87, &below.addresses)] {
            for name in names {
                let wildcard = tag == 0x82 && name.starts_with(b"*.");
                let name = if wildcard { &name[2..] } else { &name[..] };
                let within = |base: &[u8]| match tag {
                    0x82 => dns_within(name, base),
                    // An address and a mask of the same family: the masked bits must agree.
                    _ => {
                        base.len() == 2 * name.len()
                            && name
                                .iter()
                                .zip(&base[..name.len()])
                                .zip(&base[name.len()..])
                                .all(|((n, a), m)| n & m == a & m)
                    }
                };
                let permitted: Vec<&[u8]> = self.permitted.iter().filter(|(t, _)| *t == tag).map(|(_, b)| *b).collect();
                if !permitted.is_empty() && !permitted.iter().any(|base| within(base)) {
                    return Err(OUTSIDE);
                }
                // A wildcard also covers an excluded name one label below its parent.
                let excluded = |base: &[u8]| {
                    within(base)
                        || (wildcard
                            && base.first() != Some(&b'.')
                            && dns_within(base, name)
                            && base.iter().filter(|b| **b == b'.').count()
                                == name.iter().filter(|b| **b == b'.').count() + 1)
                };
                if self.excluded.iter().any(|(t, base)| *t == tag && excluded(base)) {
                    return Err(OUTSIDE);
                }
            }
        }
        // Directory names: the subject must start with a permitted name and with no excluded one.
        let starts = |base: &[u8]| below.subject.starts_with(base);
        let permitted: Vec<&[u8]> = self.permitted.iter().filter(|(t, _)| *t == 0xa4).map(|(_, b)| *b).collect();
        if (!permitted.is_empty() && !below.subject.is_empty() && !permitted.iter().any(|b| starts(b)))
            || self.excluded.iter().any(|(t, b)| *t == 0xa4 && starts(b))
        {
            return Err(OUTSIDE);
        }
        Ok(())
    }
}

/// Who the client meant to reach.
pub enum Host {
    Name(String),
    /// The 4 or 16 bytes of an IP address.
    Address(Vec<u8>),
}

impl Host {
    pub fn parse(host: &str) -> Host {
        match host.trim_start_matches('[').trim_end_matches(']').parse::<std::net::IpAddr>() {
            Ok(std::net::IpAddr::V4(v4)) => Host::Address(v4.octets().to_vec()),
            Ok(std::net::IpAddr::V6(v6)) => Host::Address(v6.octets().to_vec()),
            Err(_) => Host::Name(host.to_ascii_lowercase()),
        }
    }
}

/// A trusted root: the contents of its subject name and of its SubjectPublicKeyInfo.
#[derive(Clone)]
pub struct Anchor {
    pub subject: Vec<u8>,
    pub key_info: Vec<u8>,
    /// DNS subtrees every certificate under this root must stay in (as name constraints read); empty is no limit.
    pub dns_limits: Vec<Vec<u8>>,
}

impl Anchor {
    /// The anchor a whole certificate stands for. Only its name and key are read: how a root signed itself
    /// does not matter, so roots signed with old algorithms still work as anchors.
    pub fn from_certificate(der: &[u8]) -> Result<Anchor, &'static str> {
        const BAD: &str = "a trusted root certificate could not be read";
        let (body, _) = element(der, 0x30).ok_or(BAD)?;
        let (mut tbs, _) = element(body, 0x30).ok_or(BAD)?;
        // Version (when there), serial, algorithm, issuer and validity come before the subject.
        if let Some((_, rest)) = element(tbs, 0xa0) {
            tbs = rest;
        }
        for _ in 0..4 {
            tbs = any(tbs).ok_or(BAD)?.2;
        }
        let (subject, rest) = element(tbs, 0x30).ok_or(BAD)?;
        let (key_info, _) = element(rest, 0x30).ok_or(BAD)?;
        Ok(Anchor { subject: subject.to_vec(), key_info: key_info.to_vec(), dns_limits: Vec::new() })
    }
}

/// How many certificate authorities may stand between the server's certificate and a root.
const MAX_INTERMEDIATES: usize = 8;

/// Checks that `chain` (the server's certificate first, then whatever else it sent) leads to one of `anchors`
/// at time `now`, every signature and every authority's permissions included. The host name is not checked here.
pub fn verify_chain(chain: &[Certificate<'_>], anchors: &[Anchor], now: i64) -> Result<(), &'static str> {
    let leaf = chain.first().ok_or("the server sent no certificate")?;
    if !leaf.for_servers {
        return Err("the server's certificate is not for servers");
    }
    let mut used = vec![false; chain.len()];
    used[0] = true;
    climb(0, chain, &mut used, anchors, now, &mut vec![0])
}

/// Looks for an issuer of `chain[at]`; `path` holds the indexes from the leaf up to `at`.
fn climb(
    at: usize,
    chain: &[Certificate<'_>],
    used: &mut [bool],
    anchors: &[Anchor],
    now: i64,
    path: &mut Vec<usize>,
) -> Result<(), &'static str> {
    let certificate = &chain[at];
    let below = path.len() - 1;
    certificate.valid_at(now)?;
    for anchor in anchors.iter().filter(|a| a.subject == certificate.issuer) {
        let inside = |index: &usize| {
            chain[*index].dns_names.iter().all(|name| {
                anchor.dns_limits.iter().any(|base| dns_within(name.strip_prefix(b"*.").unwrap_or(name), base))
            })
        };
        if !anchor.dns_limits.is_empty() && !path.iter().all(inside) {
            continue;
        }
        if let Ok(key) = public_key(&anchor.key_info)
            && sig::verify(&key, certificate.scheme, certificate.signed, certificate.signature).is_ok()
        {
            return Ok(());
        }
    }
    let mut reason = "the server's certificate does not lead to a trusted root";
    if below >= MAX_INTERMEDIATES {
        return Err(reason);
    }
    for index in 0..chain.len() {
        let issuer = &chain[index];
        if used[index] || issuer.subject != certificate.issuer {
            continue;
        }
        // An authority must say it is one, may be limited in how many authorities follow it, and may limit the
        // names every certificate below it carries.
        if !issuer.authority
            || !issuer.may_sign_certificates
            || !issuer.for_servers
            || issuer.path_length.is_some_and(|limit| (limit as usize) < below)
        {
            reason = "a certificate in the chain was issued by one that may not issue certificates";
            continue;
        }
        if let Err(why) = path.iter().try_for_each(|index| issuer.allows(&chain[*index])) {
            reason = why;
            continue;
        }
        if sig::verify(&issuer.key, certificate.scheme, certificate.signed, certificate.signature).is_err() {
            reason = "a certificate's signature does not match its issuer";
            continue;
        }
        used[index] = true;
        path.push(index);
        let result = climb(index, chain, used, anchors, now, path);
        path.pop();
        used[index] = false;
        match result {
            Ok(()) => return Ok(()),
            Err(why) => reason = why,
        }
    }
    Err(reason)
}

/// The blocks with this label (such as `CERTIFICATE`) in PEM text, as DER.
pub fn pem_blocks(pem: &[u8], label: &str) -> Vec<Vec<u8>> {
    let text = String::from_utf8_lossy(pem);
    let (begin, end) = (format!("-----BEGIN {label}-----"), format!("-----END {label}-----"));
    let mut out = Vec::new();
    let mut rest = &text[..];
    while let Some(start) = rest.find(&begin) {
        let body = &rest[start + begin.len()..];
        let Some(stop) = body.find(&end) else { break };
        let packed: String = body[..stop].chars().filter(|c| !c.is_whitespace()).collect();
        if let Ok(der) = extras::encoding::base64_decode(&packed) {
            out.push(der);
        }
        rest = &body[stop..];
    }
    out
}

/// The certificates in PEM text, as DER.
pub fn pem_certificates(pem: &[u8]) -> Vec<Vec<u8>> {
    pem_blocks(pem, "CERTIFICATE")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Vec<Vec<u8>> {
        pem_certificates(
            &std::fs::read(format!("{}/../../net/tests/fixtures/tls/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap(),
        )
    }

    fn check(chain: &[Vec<u8>], roots: &[Vec<u8>], now: i64) -> Result<(), &'static str> {
        let parsed: Vec<Certificate<'_>> = chain.iter().map(|der| Certificate::parse(der)).collect::<Result<_, _>>()?;
        let anchors: Vec<Anchor> = roots.iter().map(|der| Anchor::from_certificate(der)).collect::<Result<_, _>>()?;
        verify_chain(&parsed, &anchors, now)
    }

    const NOW: i64 = 1_800_000_000;

    #[test]
    fn chains_lead_to_the_root_through_every_kind_of_signature() {
        let root = fixture("root.pem");
        // RSA and P-256 servers under an RSA authority (signed with SHA-256 and SHA-512) under a P-384 root, and
        // a P-384 server straight under the root.
        for chain in ["rsa-chain.pem", "p256-chain.pem", "p384.pem"] {
            assert_eq!(check(&fixture(chain), &root, NOW), Ok(()), "{chain}");
        }
        // The authority alone is trusted as a root too, and the order the server sends extras in is free.
        assert_eq!(check(&fixture("rsa.pem"), &fixture("authority.pem"), NOW), Ok(()));
        let mut shuffled = fixture("rsa-chain.pem");
        shuffled.push(fixture("p384.pem").remove(0));
        shuffled.swap(1, 2);
        assert_eq!(check(&shuffled, &root, NOW), Ok(()));
    }

    #[test]
    fn broken_chains_are_refused() {
        let root = fixture("root.pem");
        // No authority sent, an unknown root, before and after the valid time.
        assert!(check(&fixture("rsa.pem"), &root, NOW).is_err());
        assert!(check(&fixture("rsa-chain.pem"), &fixture("p384.pem"), NOW).is_err());
        assert_eq!(
            check(&fixture("rsa-chain.pem"), &root, 1_000_000_000),
            Err("a certificate is not valid yet (is this computer's clock right?)")
        );
        assert_eq!(check(&fixture("rsa-chain.pem"), &root, 9_000_000_000), Err("a certificate has expired"));
        // A server certificate may not issue another: the P-256 one is put forward as the RSA one's issuer.
        let mut forged = fixture("rsa.pem");
        forged.push(fixture("p256.pem").remove(0));
        assert!(check(&forged, &root, NOW).is_err());
        // One changed bit anywhere in the signed part or the signature.
        let chain = fixture("rsa-chain.pem");
        for position in [30, chain[0].len() / 2, chain[0].len() - 1] {
            let mut changed = chain.clone();
            changed[0][position] ^= 1;
            assert!(check(&changed, &root, NOW).is_err(), "byte {position}");
        }
        let mut changed = chain.clone();
        let last = changed[1].len() - 1;
        changed[1][last] ^= 1;
        assert!(check(&changed, &root, NOW).is_err());
    }

    #[test]
    fn name_constraints_hold_for_every_name_below_the_authority() {
        let root = fixture("root.pem");
        assert_eq!(check(&fixture("inside-limited.pem"), &root, NOW), Ok(()));
        for chain in ["outside-limited.pem", "excluded-limited.pem", "wildcard-limited.pem", "address-limited.pem"] {
            assert_eq!(
                check(&fixture(chain), &root, NOW),
                Err("a certificate names something its authority may not issue for"),
                "{chain}"
            );
        }
        assert!(
            dns_within(b"a.example.test", b"example.test")
                && dns_within(b"EXAMPLE.test", b"example.TEST")
                && dns_within(b"x", b"")
        );
        assert!(!dns_within(b"badexample.test", b"example.test") && !dns_within(b"example.test", b".example.test"));
    }

    #[test]
    fn names_are_matched_from_the_alternative_names() {
        let rsa = fixture("rsa.pem");
        let rsa = Certificate::parse(&rsa[0]).unwrap();
        assert!(
            rsa.names(&Host::parse("localhost"))
                && rsa.names(&Host::parse("LOCALHOST."))
                && rsa.names(&Host::parse("127.0.0.1"))
        );
        assert!(
            !rsa.names(&Host::parse("localhost.evil.test"))
                && !rsa.names(&Host::parse("127.0.0.2"))
                && !rsa.names(&Host::parse("rsa"))
        );
        let p256 = fixture("p256.pem");
        let p256 = Certificate::parse(&p256[0]).unwrap();
        assert!(p256.names(&Host::parse("www.example.test")));
        for wrong in ["example.test", "a.b.example.test", ".example.test", "www.example.test.evil"] {
            assert!(!p256.names(&Host::parse(wrong)), "{wrong}");
        }
    }

    #[test]
    fn lengths_that_do_not_add_up_are_refused() {
        assert_eq!(element(&[0x30, 0x02, 1, 2, 9], 0x30), Some((&[1u8, 2][..], &[9u8][..])));
        for bad in [
            &[0x30][..],
            &[0x30, 0x03, 1, 2],
            &[0x30, 0x80],
            &[0x30, 0x81, 0x01, 1],
            &[0x30, 0x82, 0x00, 0x81],
            &[0x30, 0x85, 1, 1, 1, 1, 1],
        ] {
            assert_eq!(element(bad, 0x30), None, "{bad:?}");
        }
        assert_eq!(time(b"\x17\x0d700101000000Z").map(|t| t.0), Some(0));
        assert_eq!(time(b"\x18\x0f20380119031408Z").map(|t| t.0), Some(2_147_483_648));
        assert_eq!(time(b"\x17\x0d491231235959Z").map(|t| t.0), Some(2_524_607_999));
        assert!(time(b"\x17\x0d7013010000 0Z").is_none());
    }
}
