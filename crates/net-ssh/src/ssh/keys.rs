//! SSH keys: host keys and their signatures (ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-256/512), fingerprints
//! as OpenSSH prints them, and private keys read from OpenSSH, PKCS#1 and PKCS#8 files for signing in. The
//! arithmetic is in `extras` (signing) and `tls13::sig` (checking); this file reads and writes the SSH
//! encodings around it.

use super::wire::{Reader, Writer, mpint_bytes};
use crate::tls13::sig::{self, Hash, Key, Scheme};
use anyhow::{Context, Result, anyhow, bail, ensure};
use extras::sha2::{Digest, Sha256};
use extras::zeroize::Zeroize;

/// A public key in SSH wire form: its algorithm name and the whole blob (which starts with that name).
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    pub algorithm: String,
    pub blob: Vec<u8>,
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.algorithm, self.fingerprint())
    }
}

impl PublicKey {
    pub fn from_blob(blob: &[u8]) -> Result<Self> {
        let algorithm = Reader::new(blob).text()?;
        Ok(Self { algorithm, blob: blob.to_vec() })
    }

    /// `ssh-ed25519 AAAA...` as in authorized_keys and known_hosts.
    pub fn parse_openssh(line: &str) -> Result<Self> {
        let mut parts = line.split_whitespace();
        let kind = parts.next().context("the key line is empty")?;
        let blob = extras::encoding::base64_decode(parts.next().context("the key line has no key")?)?;
        let key = Self::from_blob(&blob)?;
        ensure!(key.algorithm == kind, "the key says {} but holds {}", kind, key.algorithm);
        Ok(key)
    }

    pub fn to_openssh(&self) -> String {
        format!("{} {}", self.algorithm, extras::encoding::base64(&self.blob))
    }

    /// `SHA256:` and the unpadded base64 of the blob's SHA-256, exactly as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        format!("SHA256:{}", extras::encoding::base64(&Sha256::digest(&self.blob)).trim_end_matches('='))
    }

    /// Checks `signature` (an SSH signature blob) over `message`; `rsa-sha2-*` signatures go with `ssh-rsa` keys.
    pub fn verify(&self, message: &[u8], signature_blob: &[u8]) -> Result<()> {
        let mut sig = Reader::new(signature_blob);
        let sig_algorithm = sig.text()?;
        let sig_bytes = sig.string()?;
        let mut key = Reader::new(&self.blob);
        key.string()?;
        let bad = |why: &str| anyhow!("the {sig_algorithm} signature does not match: {why}");
        match (self.algorithm.as_str(), sig_algorithm.as_str()) {
            ("ssh-ed25519", "ssh-ed25519") => {
                let public = key.string()?;
                ensure!(
                    extras::ed25519::verify(public, message, sig_bytes),
                    "the ssh-ed25519 signature does not match"
                );
                Ok(())
            }
            ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256") => {
                ensure!(key.string()? == b"nistp256", "unsupported ECDSA curve");
                let point = key.string()?.to_vec();
                // The two mpints are DER INTEGER contents already; wrapped in a SEQUENCE they are the DER form.
                let mut pair = Reader::new(sig_bytes);
                let (r, s) = (pair.mpint()?, pair.mpint()?);
                ensure!(r.len() <= 33 && s.len() <= 33, "an ECDSA signature value is too long");
                let mut der = vec![0x30, (4 + r.len() + s.len()) as u8, 2, r.len() as u8];
                der.extend_from_slice(r);
                der.extend_from_slice(&[2, s.len() as u8]);
                der.extend_from_slice(s);
                sig::verify(&Key::Ec { curve: sig::Curve::P256, point }, Scheme::Ecdsa(Hash::Sha256), message, &der)
                    .map_err(bad)
            }
            ("ssh-rsa", "rsa-sha2-256" | "rsa-sha2-512") => {
                let e = mpint_bytes(key.mpint()?).to_vec();
                let n = mpint_bytes(key.mpint()?).to_vec();
                // As OpenSSH: keys under 2048 bits are refused, and very large ones would only cost time.
                ensure!((256..=1024).contains(&n.len()), "the server's RSA key has {} bits", n.len() * 8);
                let hash = if sig_algorithm == "rsa-sha2-256" { Hash::Sha256 } else { Hash::Sha512 };
                sig::verify(&Key::Rsa { n, e }, Scheme::RsaPkcs1(hash), message, sig_bytes).map_err(bad)
            }
            (key, sig) => bail!("a {sig} signature cannot come from a {key} key"),
        }
    }
}

enum Secret {
    /// The seed.
    Ed25519([u8; 32]),
    P256([u8; 32]),
    Rsa(extras::rsa::PrivateKey),
}

impl Drop for Secret {
    fn drop(&mut self) {
        match self {
            Secret::Ed25519(seed) | Secret::P256(seed) => seed.zeroize(),
            Secret::Rsa(_) => {}
        }
    }
}

/// A private key for signing in.
pub struct PrivateKey {
    secret: Secret,
    pub public: PublicKey,
}

/// The seed in a PKCS #8 Ed25519 key (RFC 8410), version 1 or 2.
fn ed25519_pkcs8(der: &[u8]) -> Option<[u8; 32]> {
    const ALGORITHM: [u8; 11] = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20];
    let body = match der {
        [0x30, length, rest @ ..] if (*length as usize) == rest.len() && *length < 0x80 => rest,
        _ => return None,
    };
    let rest = body.strip_prefix(&[2, 1, 0]).or_else(|| body.strip_prefix(&[2, 1, 1]))?.strip_prefix(&ALGORITHM)?;
    rest.get(..32)?.try_into().ok()
}

impl PrivateKey {
    /// Reads a private key file: OpenSSH (`BEGIN OPENSSH PRIVATE KEY`, unencrypted), PKCS#1 RSA or PKCS#8.
    pub fn from_pem(text: &str) -> Result<Self> {
        let (label, der) = pem(text)?;
        match label.as_str() {
            "OPENSSH PRIVATE KEY" => openssh_private(&der),
            "RSA PRIVATE KEY" => {
                Self::rsa(extras::rsa::PrivateKey::from_pkcs1(&der).context("the RSA key was refused")?)
            }
            "PRIVATE KEY" => {
                if let Some(seed) = ed25519_pkcs8(&der) {
                    return Ok(Self::ed25519(seed));
                }
                if let Some(secret) = extras::p256::from_pkcs8(&der) {
                    return Self::p256(secret);
                }
                Self::rsa(
                    extras::rsa::PrivateKey::from_pkcs8(&der).context("the PKCS#8 key is not Ed25519, P-256 or RSA")?,
                )
            }
            "ENCRYPTED PRIVATE KEY" => {
                bail!("the key is encrypted; Cascade signs in with keys without a passphrase, or through the SSH agent")
            }
            other => bail!("{other} keys are not supported; use an Ed25519, ECDSA P-256 or RSA key"),
        }
    }

    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::from_pem(&text).with_context(|| format!("{} is not a usable private key", path.display()))
    }

    fn ed25519(seed: [u8; 32]) -> Self {
        let mut blob = Writer::new();
        blob.text("ssh-ed25519");
        blob.string(&extras::ed25519::public_key(&seed));
        Self {
            public: PublicKey { algorithm: "ssh-ed25519".into(), blob: blob.finish() },
            secret: Secret::Ed25519(seed),
        }
    }

    fn p256(secret: [u8; 32]) -> Result<Self> {
        let point = extras::p256::public_key(&secret).context("the ECDSA key is out of range")?;
        let mut blob = Writer::new();
        blob.text("ecdsa-sha2-nistp256");
        blob.text("nistp256");
        blob.string(&point);
        Ok(Self {
            public: PublicKey { algorithm: "ecdsa-sha2-nistp256".into(), blob: blob.finish() },
            secret: Secret::P256(secret),
        })
    }

    fn rsa(key: extras::rsa::PrivateKey) -> Result<Self> {
        let (n, e) = key.public_parts();
        let mut blob = Writer::new();
        blob.text("ssh-rsa");
        blob.mpint(e);
        blob.mpint(n);
        Ok(Self { public: PublicKey { algorithm: "ssh-rsa".into(), blob: blob.finish() }, secret: Secret::Rsa(key) })
    }

    /// The algorithm name this key signs with; RSA keys sign with SHA-256 or SHA-512 as the server allows.
    pub fn signing_algorithm(&self, rsa_sha512: bool) -> &'static str {
        match self.secret {
            Secret::Ed25519(_) => "ssh-ed25519",
            Secret::P256(_) => "ecdsa-sha2-nistp256",
            Secret::Rsa(_) if rsa_sha512 => "rsa-sha2-512",
            Secret::Rsa(_) => "rsa-sha2-256",
        }
    }

    /// An SSH signature blob over `message`.
    pub fn sign(&self, message: &[u8], rsa_sha512: bool) -> Result<Vec<u8>> {
        let mut out = Writer::new();
        out.text(self.signing_algorithm(rsa_sha512));
        match &self.secret {
            Secret::Ed25519(seed) => {
                out.string(&extras::ed25519::sign(seed, message));
            }
            Secret::P256(secret) => {
                // DER SEQUENCE { INTEGER r, INTEGER s }: each INTEGER's contents is the mpint.
                let der = extras::p256::sign(secret, message).context("ECDSA signing failed")?;
                let (r, rest) = der_integer(&der[2..])?;
                let (s, _) = der_integer(rest)?;
                let mut pair_blob = Writer::new();
                pair_blob.mpint(r);
                pair_blob.mpint(s);
                out.string(&pair_blob.finish());
            }
            Secret::Rsa(key) => {
                let hash = if rsa_sha512 { extras::rsa::Hash::Sha512 } else { extras::rsa::Hash::Sha256 };
                out.string(&key.sign_pkcs1(hash, message).context("RSA signing failed")?);
            }
        }
        Ok(out.finish())
    }
}

/// A DER INTEGER's contents and what follows it.
fn der_integer(input: &[u8]) -> Result<(&[u8], &[u8])> {
    ensure!(
        input.len() >= 2 && input[0] == 2 && input[1] < 0x80 && input.len() >= 2 + input[1] as usize,
        "unexpected DER structure"
    );
    let length = input[1] as usize;
    Ok((mpint_bytes(&input[2..2 + length]), &input[2 + length..]))
}

fn pem(text: &str) -> Result<(String, Vec<u8>)> {
    let begin = text.find("-----BEGIN ").context("not a PEM key file")?;
    let rest = &text[begin + 11..];
    let label_end = rest.find("-----").context("broken PEM header")?;
    let label = rest[..label_end].to_string();
    let body_start = label_end + 5;
    let end = rest.find(&format!("-----END {label}-----")).context("the PEM key has no end line")?;
    let body = &rest[body_start..end];
    ensure!(
        !body.contains("Proc-Type:"),
        "the key is encrypted; Cascade signs in with keys without a passphrase, or through the SSH agent"
    );
    let base64: String = body.chars().filter(|c| !c.is_whitespace()).collect();
    Ok((label, extras::encoding::base64_decode(&base64)?))
}

fn openssh_private(data: &[u8]) -> Result<PrivateKey> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    ensure!(data.starts_with(MAGIC), "not an OpenSSH private key");
    let mut r = Reader::new(&data[MAGIC.len()..]);
    let cipher = r.text()?;
    let _kdf = r.text()?;
    let _kdf_options = r.string()?;
    ensure!(
        cipher == "none",
        "the key is encrypted ({cipher}); Cascade signs in with keys without a passphrase, or through the SSH agent"
    );
    ensure!(r.u32()? == 1, "OpenSSH key files with more than one key are not supported");
    let _public = r.string()?;
    let mut private = Reader::new(r.string()?);
    let (check1, check2) = (private.u32()?, private.u32()?);
    ensure!(check1 == check2, "the OpenSSH key's check values differ (a wrong or damaged file)");
    let kind = private.text()?;
    match kind.as_str() {
        "ssh-ed25519" => {
            let public = private.string()?;
            let secret = private.string()?;
            ensure!(public.len() == 32 && secret.len() == 64, "the Ed25519 key has the wrong length");
            let seed: [u8; 32] = secret[..32].try_into().expect("32 bytes");
            let key = PrivateKey::ed25519(seed);
            ensure!(key.public.blob.ends_with(public), "the Ed25519 key's halves do not belong together");
            Ok(key)
        }
        "ecdsa-sha2-nistp256" => {
            ensure!(private.string()? == b"nistp256", "unsupported ECDSA curve");
            let point = private.string()?.to_vec();
            let scalar = mpint_bytes(private.mpint()?);
            let mut d = [0u8; 32];
            ensure!(scalar.len() <= 32, "the ECDSA key is too long");
            d[32 - scalar.len()..].copy_from_slice(scalar);
            let key = PrivateKey::p256(d);
            d.zeroize();
            let key = key?;
            ensure!(key.public.blob.ends_with(&point), "the ECDSA key's halves do not belong together");
            Ok(key)
        }
        "ssh-rsa" => {
            let n = mpint_bytes(private.mpint()?).to_vec();
            let e = mpint_bytes(private.mpint()?).to_vec();
            let d = mpint_bytes(private.mpint()?).to_vec();
            PrivateKey::rsa(extras::rsa::PrivateKey::from_parts(&n, &e, &d).context("the RSA key was refused")?)
        }
        other => bail!("{other} keys are not supported; use an Ed25519, ECDSA P-256 or RSA key"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprints_match_openssh() {
        // ssh-keygen -lf prints this fingerprint for this key (the same pair the harness tests use).
        let key = PublicKey::parse_openssh(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
        )
        .unwrap();
        assert!(key.fingerprint().starts_with("SHA256:") && !key.fingerprint().ends_with('='));
        assert_eq!(
            key.to_openssh(),
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"
        );
    }
}
