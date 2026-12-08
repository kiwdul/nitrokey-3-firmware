#![no_std]

//! Composite ML-DSA-87 + ECDSA P-384 signatures (`id-MLDSA87-ECDSA-P384-SHA512`).
//!
//! Pinned specifications:
//! - FIPS 204 (Final, August 13, 2024): ML-DSA-87
//! - RFC 10073 (November 2026): Composite ML-DSA (`1.3.6.1.5.5.7.6.49`)
//! - `draft-ietf-sshm-composite-sigs-01` (November 17, 2026): `ssh-mldsa87-p384`

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "rfc10073-der")]
pub mod der;
#[cfg(feature = "ssh")]
pub mod ssh;

use sha2::{Digest, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

/// RFC 10073 §2.2 / `draft-ietf-sshm-composite-sigs-01` §4.2.2 fixed domain prefix.
pub const COMPOSITE_PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";

/// RFC 10073 §6 / `draft-ietf-sshm-composite-sigs-01` §4.2.2.2 label for MLDSA87-ECDSA-P384-SHA512.
pub const COMPOSITE_LABEL: &[u8; 33] = b"COMPSIG-MLDSA87-ECDSA-P384-SHA512";

/// ASN.1 OID for `id-MLDSA87-ECDSA-P384-SHA512` (RFC 10073 §6).
pub const RFC10073_OID_STR: &str = "1.3.6.1.5.5.7.6.49";

pub const MLDSA87_SEED_LEN: usize = mldsa87_native_sys::SEED_BYTES;
pub const MLDSA87_PK_LEN: usize = mldsa87_native_sys::PUBLIC_KEY_BYTES;
pub const MLDSA87_SK_LEN: usize = mldsa87_native_sys::SECRET_KEY_BYTES;
pub const MLDSA87_SIG_LEN: usize = mldsa87_native_sys::SIGNATURE_BYTES;

pub const P384_SCALAR_LEN: usize = 48;
pub const P384_PK_RAW_LEN: usize = 96;
pub const P384_PK_SEC1_LEN: usize = 97;
pub const P384_SIG_RAW_LEN: usize = 96;

/// Raw composite public key length (`mldsa_pk[2592] || q_sec1_uncompressed[97]`).
pub const RAW_COMPOSITE_PK_LEN: usize = MLDSA87_PK_LEN + P384_PK_SEC1_LEN;
/// Raw composite signature length (`mldsa_sig[4627] || r[48] || s[48]`).
pub const RAW_COMPOSITE_SIG_LEN: usize = MLDSA87_SIG_LEN + P384_SIG_RAW_LEN;

/// Maximum application context length in bytes (`len(ctx)` fits in a `u8`).
pub const MAX_CTX_LEN: usize = 255;

/// Fixed length of `M'` without context: `32 (Prefix) + 33 (Label) + 1 (len(ctx)) + 64 (SHA-512(M))`.
pub const M_PRIME_BASE_LEN: usize = 32 + 33 + 1 + 64;
/// Maximum byte length of `M'`.
pub const M_PRIME_MAX_LEN: usize = M_PRIME_BASE_LEN + MAX_CTX_LEN;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    ContextTooLong,
    InvalidPublicKey,
    InvalidSecretKey,
    InvalidSignature,
    InvalidFormat,
    TrailingData,
    NativeError(mldsa87_native_sys::NativeError),
    P384Error,
}

impl From<mldsa87_native_sys::NativeError> for Error {
    fn from(err: mldsa87_native_sys::NativeError) -> Self {
        Self::NativeError(err)
    }
}

/// Message representative `M' = Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
#[derive(Clone, Zeroize)]
pub struct MPrime {
    buf: [u8; M_PRIME_MAX_LEN],
    len: usize,
}

impl MPrime {
    /// Constructs `M'` from an already-computed `SHA-512(M)` digest and `ctx`.
    pub fn from_prehash(sha512_digest: &[u8; 64], ctx: &[u8]) -> Result<Self, Error> {
        if ctx.len() > MAX_CTX_LEN {
            return Err(Error::ContextTooLong);
        }
        let mut buf = [0u8; M_PRIME_MAX_LEN];
        let mut pos = 0;
        buf[pos..pos + COMPOSITE_PREFIX.len()].copy_from_slice(COMPOSITE_PREFIX);
        pos += COMPOSITE_PREFIX.len();
        buf[pos..pos + COMPOSITE_LABEL.len()].copy_from_slice(COMPOSITE_LABEL);
        pos += COMPOSITE_LABEL.len();
        buf[pos] = ctx.len() as u8;
        pos += 1;
        if !ctx.is_empty() {
            buf[pos..pos + ctx.len()].copy_from_slice(ctx);
            pos += ctx.len();
        }
        buf[pos..pos + 64].copy_from_slice(sha512_digest);
        pos += 64;
        Ok(Self { buf, len: pos })
    }

    /// Constructs `M'` by hashing `message` with SHA-512.
    pub fn from_message(message: &[u8], ctx: &[u8]) -> Result<Self, Error> {
        let mut h = StreamingSha512::new();
        h.update(message);
        h.finalize_m_prime(ctx)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }

    /// Computes `SHA-384(M')`, which is the exact digest signed/verified by ECDSA P-384.
    pub fn sha384_digest(&self) -> [u8; 48] {
        let mut hasher = Sha384::new();
        hasher.update(self.as_bytes());
        hasher.finalize().into()
    }
}

/// Streaming SHA-512 accumulator for constructing `M'` without buffering `M` in RAM.
pub struct StreamingSha512 {
    hasher: Sha512,
    total_len: usize,
}

impl Default for StreamingSha512 {
    fn default() -> Self {
        Self::new()
    }
}

impl StreamingSha512 {
    pub fn new() -> Self {
        Self {
            hasher: Sha512::new(),
            total_len: 0,
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        self.hasher.update(chunk);
        self.total_len = self.total_len.saturating_add(chunk.len());
    }

    pub fn total_len(&self) -> usize {
        self.total_len
    }

    pub fn finalize_m_prime(self, ctx: &[u8]) -> Result<MPrime, Error> {
        if ctx.len() > MAX_CTX_LEN {
            return Err(Error::ContextTooLong);
        }
        let digest: [u8; 64] = self.hasher.finalize().into();
        MPrime::from_prehash(&digest, ctx)
    }
}

/// Derives the 2,592-byte ML-DSA-87 public key from a 32-byte seed.
///
/// Zeroizes the temporary expanded secret key before returning.
pub fn mldsa87_derive_pk(
    seed: &[u8; MLDSA87_SEED_LEN],
    pk_out: &mut [u8; MLDSA87_PK_LEN],
) -> Result<(), Error> {
    let mut sk = Zeroizing::new([0u8; MLDSA87_SK_LEN]);
    mldsa87_native_sys::keypair_internal(seed, pk_out, &mut sk)?;
    Ok(())
}

/// Signs `m_prime` using ML-DSA-87 with `ctx = COMPOSITE_LABEL` and caller-supplied `rnd`.
///
/// Re-expands `sk` from `seed` inside a `Zeroizing` buffer and wipes it on exit.
pub fn mldsa87_sign_m_prime(
    seed: &[u8; MLDSA87_SEED_LEN],
    m_prime: &MPrime,
    rnd: &[u8; 32],
    sig_out: &mut [u8; MLDSA87_SIG_LEN],
) -> Result<(), Error> {
    let mut pk_dummy = [0u8; MLDSA87_PK_LEN];
    let mut sk = Zeroizing::new([0u8; MLDSA87_SK_LEN]);
    mldsa87_native_sys::keypair_internal(seed, &mut pk_dummy, &mut sk)?;
    mldsa87_native_sys::sign_pure(&sk, m_prime.as_bytes(), COMPOSITE_LABEL, rnd, sig_out)?;
    Ok(())
}

/// Verifies an ML-DSA-87 signature over `m_prime` with `ctx = COMPOSITE_LABEL`.
#[cfg(feature = "verify")]
pub fn mldsa87_verify_m_prime(
    pk: &[u8; MLDSA87_PK_LEN],
    m_prime: &MPrime,
    sig: &[u8; MLDSA87_SIG_LEN],
) -> bool {
    mldsa87_native_sys::verify_pure(pk, m_prime.as_bytes(), COMPOSITE_LABEL, sig)
}

/// Signs `m_prime` using both ML-DSA-87 (from `mldsa_seed`) and an external P-384 prehash signer
/// (e.g. SE050 or Trussed Core), writing `mldsa_sig[4627] || r[48] || s[48]` into `sig_out`.
///
/// Fails closed (zeroizes `sig_out`) if either component fails.
pub fn composite_sign_m_prime_with_p384<E, F>(
    mldsa_seed: &[u8; MLDSA87_SEED_LEN],
    m_prime: &MPrime,
    mldsa_rnd: &[u8; 32],
    sig_out: &mut [u8; RAW_COMPOSITE_SIG_LEN],
    sign_p384_sha384: F,
) -> Result<(), EitherError<E>>
where
    F: FnOnce(&[u8; 48]) -> Result<[u8; P384_SIG_RAW_LEN], E>,
{
    let (mldsa_part, ecdsa_part) = sig_out.split_at_mut(MLDSA87_SIG_LEN);
    let mldsa_arr: &mut [u8; MLDSA87_SIG_LEN] = mldsa_part.try_into().unwrap();
    if let Err(err) = mldsa87_sign_m_prime(mldsa_seed, m_prime, mldsa_rnd, mldsa_arr) {
        sig_out.zeroize();
        return Err(EitherError::Composite(err));
    }

    let digest = m_prime.sha384_digest();
    match sign_p384_sha384(&digest) {
        Ok(raw_sig) => {
            ecdsa_part.copy_from_slice(&raw_sig);
            Ok(())
        }
        Err(err) => {
            sig_out.zeroize();
            Err(EitherError::P384(err))
        }
    }
}

#[derive(Debug)]
pub enum EitherError<E> {
    Composite(Error),
    P384(E),
}

/// Converts a 96-byte raw P-384 public key (`X || Y`) to a 97-byte uncompressed SEC1 point (`0x04 || X || Y`).
pub fn p384_raw_to_sec1(raw: &[u8; P384_PK_RAW_LEN]) -> [u8; P384_PK_SEC1_LEN] {
    let mut out = [0u8; P384_PK_SEC1_LEN];
    out[0] = 0x04;
    out[1..].copy_from_slice(raw);
    out
}

/// Computes `SHA-256(mldsa_pk || q_sec1)` for key integrity metadata.
pub fn composite_pk_sha256(
    mldsa_pk: &[u8; MLDSA87_PK_LEN],
    p384_q_sec1: &[u8; P384_PK_SEC1_LEN],
) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(mldsa_pk);
    h.update(p384_q_sec1);
    h.finalize().into()
}

/// Validates an uncompressed 97-byte SEC1 P-384 public key point (`0x04 || X || Y`, non-identity, on curve).
#[cfg(feature = "p384-software")]
pub fn validate_p384_sec1_pubkey(q_sec1: &[u8]) -> Result<p384::ecdsa::VerifyingKey, Error> {
    if q_sec1.len() != P384_PK_SEC1_LEN || q_sec1[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    p384::ecdsa::VerifyingKey::from_sec1_bytes(q_sec1).map_err(|_| Error::InvalidPublicKey)
}

/// Derives the 97-byte uncompressed SEC1 public key from a 48-byte P-384 private scalar `d`.
#[cfg(feature = "p384-software")]
pub fn p384_public_key_sec1(scalar: &[u8; P384_SCALAR_LEN]) -> Result<[u8; P384_PK_SEC1_LEN], Error> {
    use p384::elliptic_curve::sec1::ToEncodedPoint;
    let sk = p384::SecretKey::from_bytes(scalar.into()).map_err(|_| Error::InvalidSecretKey)?;
    let pt = sk.public_key().to_encoded_point(false);
    let bytes = pt.as_bytes();
    if bytes.len() != P384_PK_SEC1_LEN {
        return Err(Error::InvalidPublicKey);
    }
    let mut out = [0u8; P384_PK_SEC1_LEN];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Signs `sha384_digest` with a 48-byte P-384 scalar (RFC 6979 deterministic).
#[cfg(feature = "p384-software")]
pub fn p384_sign_prehash_deterministic(
    scalar: &[u8; P384_SCALAR_LEN],
    sha384_digest: &[u8; 48],
) -> Result<[u8; P384_SIG_RAW_LEN], Error> {
    use p384::ecdsa::signature::hazmat::PrehashSigner;
    let sk = p384::ecdsa::SigningKey::from_bytes(scalar.into()).map_err(|_| Error::InvalidSecretKey)?;
    let sig: p384::ecdsa::Signature = sk
        .sign_prehash(sha384_digest)
        .map_err(|_| Error::P384Error)?;
    let bytes = sig.to_bytes();
    let mut out = [0u8; P384_SIG_RAW_LEN];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verifies a raw 96-byte `(r || s)` ECDSA P-384 signature against `m_prime` using `SHA-384(m_prime)`.
#[cfg(feature = "p384-software")]
pub fn p384_verify_m_prime(
    q_sec1: &[u8; P384_PK_SEC1_LEN],
    m_prime: &MPrime,
    raw_rs: &[u8; P384_SIG_RAW_LEN],
) -> bool {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    let Ok(vk) = validate_p384_sec1_pubkey(q_sec1) else {
        return false;
    };
    let Ok(sig) = p384::ecdsa::Signature::from_slice(raw_rs) else {
        return false;
    };
    let digest = m_prime.sha384_digest();
    vk.verify_prehash(&digest, &sig).is_ok()
}

/// Verifies a raw composite signature (`mldsa_sig[4627] || r[48] || s[48]`).
///
/// Requires BOTH ML-DSA-87 and ECDSA P-384 verification to succeed.
#[cfg(feature = "p384-software")]
pub fn composite_verify_raw(
    mldsa_pk: &[u8; MLDSA87_PK_LEN],
    p384_q_sec1: &[u8; P384_PK_SEC1_LEN],
    message: &[u8],
    ctx: &[u8],
    raw_sig: &[u8; RAW_COMPOSITE_SIG_LEN],
) -> bool {
    let Ok(m_prime) = MPrime::from_message(message, ctx) else {
        return false;
    };
    let mldsa_sig: &[u8; MLDSA87_SIG_LEN] = &raw_sig[..MLDSA87_SIG_LEN].try_into().unwrap();
    let p384_sig: &[u8; P384_SIG_RAW_LEN] = &raw_sig[MLDSA87_SIG_LEN..].try_into().unwrap();

    let mldsa_ok = mldsa87_verify_m_prime(mldsa_pk, &m_prime, mldsa_sig);
    let ecdsa_ok = p384_verify_m_prime(p384_q_sec1, &m_prime, p384_sig);
    mldsa_ok && ecdsa_ok
}
