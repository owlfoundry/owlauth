mod custody;
pub(crate) mod providers;

pub(crate) use custody::SoftwareCustodyProvider;

use std::{fmt, sync::Arc};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use ed25519_dalek::{Signature, VerifyingKey};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const ENVELOPE_FORMAT: u8 = 1;
const HEADER_LEN: usize = 5;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const MAX_KEY_VERSIONS: usize = 8;

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub(crate) enum CryptoError {
    #[error("invalid key ring")]
    InvalidRing,
    #[error("unknown key version")]
    UnknownVersion,
    #[error("protected material authentication failed")]
    Integrity,
    #[error("cryptographic operation failed")]
    Unavailable,
}

struct RootKey {
    version: i32,
    bytes: Zeroizing<[u8; 32]>,
}

/// The first version writes; all configured versions can read.
#[derive(Clone)]
pub(crate) struct VersionedKeyRing {
    domain: &'static str,
    roots: Arc<[RootKey]>,
}

impl fmt::Debug for VersionedKeyRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VersionedKeyRing")
            .field("domain", &self.domain)
            .field("versions", &self.versions().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl VersionedKeyRing {
    pub(crate) fn parse(domain: &'static str, input: &str) -> Result<Self, CryptoError> {
        let mut roots = Vec::new();
        for item in input.split(',') {
            if roots.len() == MAX_KEY_VERSIONS {
                return Err(CryptoError::InvalidRing);
            }
            let (version, key) = item.split_once(':').ok_or(CryptoError::InvalidRing)?;
            let version: i32 = version.parse().map_err(|_| CryptoError::InvalidRing)?;
            if version <= 0 || roots.iter().any(|prior: &RootKey| prior.version == version) {
                return Err(CryptoError::InvalidRing);
            }
            let key = Zeroizing::new(
                URL_SAFE_NO_PAD
                    .decode(key)
                    .map_err(|_| CryptoError::InvalidRing)?,
            );
            let bytes = Zeroizing::new(
                key.as_slice()
                    .try_into()
                    .map_err(|_| CryptoError::InvalidRing)?,
            );
            if roots
                .iter()
                .any(|root| secret_eq(root.bytes.as_ref(), key.as_ref()))
            {
                return Err(CryptoError::InvalidRing);
            }
            roots.push(RootKey { version, bytes });
        }
        Ok(Self {
            domain,
            roots: roots.into(),
        })
    }

    pub(crate) fn active_version(&self) -> i32 {
        self.roots[0].version
    }

    pub(crate) fn versions(&self) -> impl Iterator<Item = i32> + '_ {
        self.roots.iter().map(|root| root.version)
    }

    pub(crate) fn overlaps(&self, other: &Self) -> bool {
        self.roots
            .iter()
            .any(|key| other.contains_secret(key.bytes.as_ref()))
    }

    pub(crate) fn contains_secret(&self, bytes: &[u8]) -> bool {
        self.roots
            .iter()
            .any(|root| secret_eq(root.bytes.as_ref(), bytes))
    }

    fn derive(
        &self,
        version: i32,
        operation: &[u8],
        purpose: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let root = self
            .roots
            .iter()
            .find(|root| root.version == version)
            .ok_or(CryptoError::UnknownVersion)?;
        let info = frame(&[
            self.domain.as_bytes(),
            &version.to_be_bytes(),
            operation,
            purpose,
        ]);
        let hkdf = Hkdf::<Sha256>::new(Some(b"owlauth/v1/root-key"), root.bytes.as_ref());
        let mut key = Zeroizing::new([0; 32]);
        hkdf.expand(&info, key.as_mut())
            .map_err(|_| CryptoError::Unavailable)?;
        Ok(key)
    }

    pub(crate) fn seal(
        &self,
        purpose: &[u8],
        context: &[&[u8]],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let version = self.active_version();
        let mut header = [ENVELOPE_FORMAT; HEADER_LEN];
        header[1..].copy_from_slice(&version.to_be_bytes());
        let mut nonce = [0; NONCE_LEN];
        getrandom::fill(&mut nonce).map_err(|_| CryptoError::Unavailable)?;
        let aad = envelope_aad(&header, context);
        let key = self.derive(version, b"envelope", purpose)?;
        let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| CryptoError::Unavailable)?;
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CryptoError::Unavailable)?;
        let mut result = Vec::with_capacity(HEADER_LEN + NONCE_LEN + ciphertext.len());
        result.extend_from_slice(&header);
        result.extend_from_slice(&nonce);
        result.extend_from_slice(&ciphertext);
        Ok(result)
    }

    pub(crate) fn open(
        &self,
        purpose: &[u8],
        context: &[&[u8]],
        envelope: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        if envelope.len() < HEADER_LEN + NONCE_LEN + TAG_LEN || envelope[0] != ENVELOPE_FORMAT {
            return Err(CryptoError::Integrity);
        }
        let (header, payload) = envelope.split_at(HEADER_LEN);
        let (nonce, ciphertext) = payload.split_at(NONCE_LEN);
        let version =
            i32::from_be_bytes(header[1..].try_into().map_err(|_| CryptoError::Integrity)?);
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| CryptoError::Integrity)?;
        let key = self.derive(version, b"envelope", purpose)?;
        let aad = envelope_aad(header, context);
        XChaCha20Poly1305::new_from_slice(key.as_ref())
            .map_err(|_| CryptoError::Unavailable)?
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Integrity)
    }

    pub(crate) fn digest(
        &self,
        version: i32,
        purpose: &[u8],
        context: &[&[u8]],
        secret: &[u8],
    ) -> Result<[u8; 32], CryptoError> {
        let key = self.derive(version, b"digest", purpose)?;
        let mut mac = <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key.as_ref())
            .map_err(|_| CryptoError::Unavailable)?;
        mac.update(&frame(context));
        mac.update(&(secret.len() as u64).to_be_bytes());
        mac.update(secret);
        Ok(mac.finalize().into_bytes().into())
    }
}

fn frame(parts: &[&[u8]]) -> Vec<u8> {
    let mut framed = Vec::new();
    framed.extend_from_slice(&(parts.len() as u64).to_be_bytes());
    for part in parts {
        framed.extend_from_slice(&(part.len() as u64).to_be_bytes());
        framed.extend_from_slice(part);
    }
    framed
}

fn envelope_aad(header: &[u8], context: &[&[u8]]) -> Vec<u8> {
    let mut aad = frame(&[b"owlauth/v1/envelope", header]);
    aad.extend_from_slice(&frame(context));
    aad
}

pub(crate) fn secret_eq(left: &[u8], right: &[u8]) -> bool {
    bool::from(left.ct_eq(right))
}

pub(crate) fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    VerifyingKey::from_bytes(public_key).is_ok_and(|key| {
        key.verify_strict(message, &Signature::from_bytes(signature))
            .is_ok()
    })
}

#[cfg(test)]
mod tests;
