//! Checking signatures: RSA (PKCS #1 v1.5 and PSS, RFC 8017) and ECDSA on the P-256 and P-384 curves
//! (FIPS 186-4). Only checking: nothing here holds a private key, so nothing here needs to hide its timing.

use super::num::{self, Mont};
use extras::sha2::Digest;
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
            let mut hasher = D::new();
            parts.iter().for_each(|part| hasher.update(part));
            hasher.finalize().to_vec()
        }
        match self {
            Hash::Sha256 => run::<extras::sha2::Sha256>(parts),
            Hash::Sha384 => run::<extras::sha2::Sha384>(parts),
            Hash::Sha512 => run::<extras::sha2::Sha512>(parts),
        }
    }

    pub fn length(self) -> usize {
        match self {
            Hash::Sha256 => 32,
            Hash::Sha384 => 48,
            Hash::Sha512 => 64,
        }
    }

    fn block(self) -> usize {
        if self == Hash::Sha256 { 64 } else { 128 }
    }

    /// HMAC (RFC 2104) over the parts in order.
    pub fn hmac(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut pad = vec![0u8; self.block()];
        if key.len() > pad.len() {
            let short = self.digest(&[key]);
            pad[..short.len()].copy_from_slice(&short);
        } else {
            pad[..key.len()].copy_from_slice(key);
        }
        let inner_pad: Vec<u8> = pad.iter().map(|b| b ^ 0x36).collect();
        let outer_pad: Vec<u8> = pad.iter().map(|b| b ^ 0x5c).collect();
        let mut inner = Vec::with_capacity(parts.len() + 1);
        inner.push(&inner_pad[..]);
        inner.extend_from_slice(parts);
        let digest = self.digest(&inner);
        self.digest(&[&outer_pad, &digest])
    }

    /// The DigestInfo bytes that go before the hash in a PKCS #1 v1.5 signature.
    fn prefix(self) -> &'static [u8] {
        match self {
            Hash::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05, 0x00,
                0x04, 0x20,
            ],
            Hash::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02, 0x05, 0x00,
                0x04, 0x30,
            ],
            Hash::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05, 0x00,
                0x04, 0x40,
            ],
        }
    }
}

/// True when two byte strings are equal, comparing every byte whatever the first difference.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |difference, (x, y)| difference | (x ^ y)) == 0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Curve {
    P256,
    P384,
}

/// A public key as certificates carry it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Key {
    /// The modulus and the public exponent, big-endian.
    Rsa { n: Vec<u8>, e: Vec<u8> },
    /// The uncompressed point: 4, then x, then y.
    Ec { curve: Curve, point: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    RsaPkcs1(Hash),
    RsaPss(Hash),
    Ecdsa(Hash),
}

/// Checks `signature` over `message` by `key`. An error says what did not hold.
pub fn verify(key: &Key, scheme: Scheme, message: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    match (key, scheme) {
        (Key::Rsa { n, e }, Scheme::RsaPkcs1(hash)) => {
            let encoded = rsa_public(n, e, signature)?;
            let digest = hash.digest(&[message]);
            let prefix = hash.prefix();
            // The whole expected block is built and compared, so no parsing of the signer's bytes can go wrong.
            let padding = encoded
                .len()
                .checked_sub(3 + prefix.len() + digest.len())
                .filter(|p| *p >= 8)
                .ok_or("the RSA key is too short for the hash")?;
            let mut expected = Vec::with_capacity(encoded.len());
            expected.extend_from_slice(&[0, 1]);
            expected.resize(2 + padding, 0xff);
            expected.push(0);
            expected.extend_from_slice(prefix);
            expected.extend_from_slice(&digest);
            if same(&encoded, &expected) { Ok(()) } else { Err("the RSA signature does not match") }
        }
        (Key::Rsa { n, e }, Scheme::RsaPss(hash)) => {
            let encoded = rsa_public(n, e, signature)?;
            let modulus_bits = num::bits(&num::from_be(n, n.len().div_ceil(8)).ok_or("the RSA key is not valid")?);
            pss(hash, &hash.digest(&[message]), &encoded, modulus_bits - 1)
        }
        (Key::Ec { curve, point }, Scheme::Ecdsa(hash)) => ecdsa(*curve, point, &hash.digest(&[message]), signature),
        _ => Err("the signature scheme does not fit the key"),
    }
}

/// signature^e modulo n, as bytes of the modulus's length.
fn rsa_public(n: &[u8], e: &[u8], signature: &[u8]) -> Result<Vec<u8>, &'static str> {
    let n = &n[n.iter().take_while(|b| **b == 0).count()..];
    let modulus = Mont::new(n).ok_or("the RSA key is not valid")?;
    let size = num::bits(&modulus.n);
    if !(2048..=8192).contains(&size) {
        return Err("the RSA key is shorter than 2048 bits or longer than 8192");
    }
    let exponent =
        num::from_be(e, 1).filter(|e| e[0] >= 3 && e[0] & 1 == 1).ok_or("the RSA public exponent is not valid")?;
    if signature.len() != n.len() {
        return Err("the RSA signature has the wrong length");
    }
    let s = num::from_be(signature, modulus.limbs())
        .filter(|s| num::compare(s, &modulus.n) == Ordering::Less)
        .ok_or("the RSA signature is out of range")?;
    Ok(num::to_be(&modulus.leave(&modulus.power(&modulus.enter(&s), &exponent)), n.len()))
}

/// EMSA-PSS-VERIFY with a salt as long as the hash, which is what TLS and certificates use.
fn pss(hash: Hash, digest: &[u8], encoded: &[u8], bits: usize) -> Result<(), &'static str> {
    const BAD: &str = "the RSA-PSS signature does not match";
    let length = bits.div_ceil(8);
    let h = hash.length();
    // The block is the low `length` bytes; anything above them must be zero.
    let (above, block) = encoded.split_at(encoded.len() - length);
    if above.iter().any(|b| *b != 0) || length < 2 * h + 2 || block[length - 1] != 0xbc {
        return Err(BAD);
    }
    let (masked, rest) = block.split_at(length - h - 1);
    let seed = &rest[..h];
    let unused = 8 * length - bits;
    if unused > 0 && masked[0] >> (8 - unused) != 0 {
        return Err(BAD);
    }
    // MGF1: the hash of the seed and a counter, as many blocks as are needed.
    let mut data = Vec::with_capacity(masked.len() + h);
    let mut counter = 0u32;
    while data.len() < masked.len() {
        data.extend_from_slice(&hash.digest(&[seed, &counter.to_be_bytes()]));
        counter += 1;
    }
    data.truncate(masked.len());
    data.iter_mut().zip(masked).for_each(|(d, m)| *d ^= m);
    if unused > 0 {
        data[0] &= 0xff >> unused;
    }
    let (zeros, salt) = data.split_at(data.len() - h);
    let (zeros, one) = zeros.split_at(zeros.len() - 1);
    if zeros.iter().any(|b| *b != 0) || one[0] != 1 {
        return Err(BAD);
    }
    if same(&hash.digest(&[&[0; 8], digest, salt]), seed) { Ok(()) } else { Err(BAD) }
}

fn ecdsa(curve: Curve, point: &[u8], digest: &[u8], signature: &[u8]) -> Result<(), &'static str> {
    const BAD: &str = "the ECDSA signature does not match";
    // The signature is SEQUENCE { INTEGER r, INTEGER s }.
    let (body, after) = super::x509::element(signature, 0x30).ok_or(BAD)?;
    let (r, rest) = super::x509::element(body, 0x02).ok_or(BAD)?;
    let (s, rest2) = super::x509::element(rest, 0x02).ok_or(BAD)?;
    if !after.is_empty() || !rest2.is_empty() {
        return Err(BAD);
    }
    let good = if curve == Curve::P256 {
        extras::p256::verify(point, digest, r, s)
    } else {
        extras::p256::p384::verify(point, digest, r, s)
    };
    if good { Ok(()) } else { Err(BAD) }
}
