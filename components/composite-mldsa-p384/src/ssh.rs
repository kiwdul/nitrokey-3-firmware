//! SSH wire encodings and verification for `ssh-mldsa87-p384`
//! per `draft-ietf-sshm-composite-sigs-01` (2026-11-17).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest, Sha256};

use crate::{
    Error, MLDSA87_PK_LEN, MLDSA87_SIG_LEN, P384_PK_SEC1_LEN, P384_SCALAR_LEN, P384_SIG_RAW_LEN,
};

/// SSH public key / signature algorithm identifier (`draft-ietf-sshm-composite-sigs-01` §4.1.2, §8.1).
pub const SSH_KEY_TYPE: &str = "ssh-mldsa87-p384";

/// Exact byte length of `composite_mldsa87_p384_public_key`:
/// `2592 (mldsa_pk) + 4 (string len) + 97 (Q_sec1_uncompressed) = 2693`.
pub const SSH_COMPOSITE_PK_LEN: usize = MLDSA87_PK_LEN + 4 + P384_PK_SEC1_LEN;

/// Exact byte length of the full SSH public key wire blob:
/// `4 + 16 ("ssh-mldsa87-p384") + 4 + 2693 = 2717`.
pub const SSH_PUBLIC_KEY_BLOB_LEN: usize = 4 + SSH_KEY_TYPE.len() + 4 + SSH_COMPOSITE_PK_LEN;

fn put_ssh_string(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(data);
}

fn put_ssh_mpint_positive(out: &mut Vec<u8>, scalar: &[u8; P384_SCALAR_LEN]) -> Result<(), Error> {
    let first_nz = scalar.iter().position(|&b| b != 0).ok_or(Error::InvalidSignature)?;
    let mag = &scalar[first_nz..];
    let pad = usize::from((mag[0] & 0x80) != 0);
    let len = (mag.len() + pad) as u32;
    out.extend_from_slice(&len.to_be_bytes());
    if pad == 1 {
        out.push(0x00);
    }
    out.extend_from_slice(mag);
    Ok(())
}

fn read_ssh_string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], Error> {
    if input.len() < 4 {
        return Err(Error::InvalidFormat);
    }
    let len = u32::from_be_bytes(input[..4].try_into().unwrap()) as usize;
    *input = &input[4..];
    if input.len() < len {
        return Err(Error::InvalidFormat);
    }
    let (head, tail) = input.split_at(len);
    *input = tail;
    Ok(head)
}

fn read_ssh_mpint_p384(input: &mut &[u8]) -> Result<[u8; P384_SCALAR_LEN], Error> {
    let bytes = read_ssh_string(input)?;
    if bytes.is_empty() {
        return Err(Error::InvalidSignature);
    }
    // Reject negative mpints.
    if (bytes[0] & 0x80) != 0 {
        return Err(Error::InvalidSignature);
    }
    // Reject non-minimal leading zeros per RFC 4251 §5.
    if bytes.len() > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(Error::InvalidSignature);
    }
    let mag = if bytes[0] == 0x00 { &bytes[1..] } else { bytes };
    if mag.is_empty() || mag.len() > P384_SCALAR_LEN {
        return Err(Error::InvalidSignature);
    }
    let mut out = [0u8; P384_SCALAR_LEN];
    out[P384_SCALAR_LEN - mag.len()..].copy_from_slice(mag);
    Ok(out)
}

/// Encodes an SSH public key wire blob (`draft-ietf-sshm-composite-sigs-01` §4.1.2.1 & §4.1.3):
/// `string("ssh-mldsa87-p384") || string(mldsa_pk[2592] || string(Q[97]))`.
pub fn encode_ssh_pubkey(
    mldsa_pk: &[u8; MLDSA87_PK_LEN],
    p384_q_sec1: &[u8; P384_PK_SEC1_LEN],
) -> Result<Vec<u8>, Error> {
    if p384_q_sec1[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    let mut blob = Vec::with_capacity(SSH_PUBLIC_KEY_BLOB_LEN);
    put_ssh_string(&mut blob, SSH_KEY_TYPE.as_bytes());
    blob.extend_from_slice(&(SSH_COMPOSITE_PK_LEN as u32).to_be_bytes());
    blob.extend_from_slice(mldsa_pk);
    put_ssh_string(&mut blob, p384_q_sec1);
    debug_assert_eq!(blob.len(), SSH_PUBLIC_KEY_BLOB_LEN);
    Ok(blob)
}

/// Decodes and validates an SSH `ssh-mldsa87-p384` public key wire blob.
pub fn decode_ssh_pubkey(
    blob: &[u8],
) -> Result<([u8; MLDSA87_PK_LEN], [u8; P384_PK_SEC1_LEN]), Error> {
    let mut cursor = blob;
    let ktype = read_ssh_string(&mut cursor)?;
    if ktype != SSH_KEY_TYPE.as_bytes() {
        return Err(Error::InvalidPublicKey);
    }
    let composite = read_ssh_string(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(Error::TrailingData);
    }
    if composite.len() < MLDSA87_PK_LEN {
        return Err(Error::InvalidPublicKey);
    }
    let (mldsa_slice, mut q_cursor) = composite.split_at(MLDSA87_PK_LEN);
    let q_slice = read_ssh_string(&mut q_cursor)?;
    if !q_cursor.is_empty() {
        return Err(Error::TrailingData);
    }
    if q_slice.len() != P384_PK_SEC1_LEN || q_slice[0] != 0x04 {
        return Err(Error::InvalidPublicKey);
    }
    #[cfg(feature = "p384-software")]
    crate::validate_p384_sec1_pubkey(q_slice)?;

    let mldsa_pk: [u8; MLDSA87_PK_LEN] = mldsa_slice.try_into().unwrap();
    let q_sec1: [u8; P384_PK_SEC1_LEN] = q_slice.try_into().unwrap();
    Ok((mldsa_pk, q_sec1))
}

/// Encodes an SSH `ssh-mldsa87-p384` signature wire blob (`draft-ietf-sshm-composite-sigs-01` §4.2.2.2 & §4.2.2.3):
/// `string("ssh-mldsa87-p384") || string(mldsa_sig[4627] || mpint(r) || mpint(s))`.
pub fn encode_ssh_signature(
    mldsa_sig: &[u8; MLDSA87_SIG_LEN],
    raw_rs: &[u8; P384_SIG_RAW_LEN],
) -> Result<Vec<u8>, Error> {
    let r: &[u8; P384_SCALAR_LEN] = raw_rs[..P384_SCALAR_LEN].try_into().unwrap();
    let s: &[u8; P384_SCALAR_LEN] = raw_rs[P384_SCALAR_LEN..].try_into().unwrap();

    let mut csig = Vec::with_capacity(MLDSA87_SIG_LEN + 2 * (4 + 1 + P384_SCALAR_LEN));
    csig.extend_from_slice(mldsa_sig);
    put_ssh_mpint_positive(&mut csig, r)?;
    put_ssh_mpint_positive(&mut csig, s)?;

    let mut out = Vec::with_capacity(4 + SSH_KEY_TYPE.len() + 4 + csig.len());
    put_ssh_string(&mut out, SSH_KEY_TYPE.as_bytes());
    put_ssh_string(&mut out, &csig);
    Ok(out)
}

/// Decodes an SSH `ssh-mldsa87-p384` signature wire blob into `(mldsa_sig, raw_rs)`.
pub fn decode_ssh_signature(
    sig_blob: &[u8],
) -> Result<([u8; MLDSA87_SIG_LEN], [u8; P384_SIG_RAW_LEN]), Error> {
    let mut cursor = sig_blob;
    let alg = read_ssh_string(&mut cursor)?;
    if alg != SSH_KEY_TYPE.as_bytes() {
        return Err(Error::InvalidSignature);
    }
    let csig = read_ssh_string(&mut cursor)?;
    if !cursor.is_empty() {
        return Err(Error::TrailingData);
    }
    if csig.len() <= MLDSA87_SIG_LEN {
        return Err(Error::InvalidSignature);
    }
    let (mldsa_slice, mut rs_cursor) = csig.split_at(MLDSA87_SIG_LEN);
    let r = read_ssh_mpint_p384(&mut rs_cursor)?;
    let s = read_ssh_mpint_p384(&mut rs_cursor)?;
    if !rs_cursor.is_empty() {
        return Err(Error::TrailingData);
    }
    let mldsa_sig: [u8; MLDSA87_SIG_LEN] = mldsa_slice.try_into().unwrap();
    let mut raw_rs = [0u8; P384_SIG_RAW_LEN];
    raw_rs[..P384_SCALAR_LEN].copy_from_slice(&r);
    raw_rs[P384_SCALAR_LEN..].copy_from_slice(&s);
    Ok((mldsa_sig, raw_rs))
}

/// Verifies an SSH `ssh-mldsa87-p384` signature blob against a public key blob and raw SSH message `M`.
///
/// Enforces empty `ctx` per `draft-ietf-sshm-composite-sigs-01` §4.2.1 and requires BOTH
/// ML-DSA-87 and ECDSA-P384-SHA384 verification to pass.
#[cfg(feature = "p384-software")]
pub fn verify_ssh_signature(pubkey_blob: &[u8], message: &[u8], sig_blob: &[u8]) -> bool {
    let Ok((mldsa_pk, q_sec1)) = decode_ssh_pubkey(pubkey_blob) else {
        return false;
    };
    let Ok((mldsa_sig, raw_rs)) = decode_ssh_signature(sig_blob) else {
        return false;
    };
    let mut raw_sig = [0u8; crate::RAW_COMPOSITE_SIG_LEN];
    raw_sig[..MLDSA87_SIG_LEN].copy_from_slice(&mldsa_sig);
    raw_sig[MLDSA87_SIG_LEN..].copy_from_slice(&raw_rs);
    crate::composite_verify_raw(&mldsa_pk, &q_sec1, message, b"", &raw_sig)
}

/// Computes the raw 32-byte SHA-256 fingerprint of an encoded SSH public key blob (RFC 4255 / OpenSSH).
pub fn ssh_fingerprint_sha256_raw(pubkey_blob: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(pubkey_blob);
    h.finalize().into()
}

/// Formats OpenSSH `SHA256:<unpadded-base64>` fingerprint string.
pub fn ssh_fingerprint_sha256(pubkey_blob: &[u8]) -> String {
    let digest = ssh_fingerprint_sha256_raw(pubkey_blob);
    format!("SHA256:{}", base64_encode(&digest, false))
}

/// Formats lowercase hex SHA-256 digest (for SSHFP RRs as in `draft-ietf-sshm-composite-sigs-01` §6).
pub fn sshfp_sha256_hex(pubkey_blob: &[u8]) -> String {
    let digest = ssh_fingerprint_sha256_raw(pubkey_blob);
    let mut s = String::with_capacity(64);
    for b in digest {
        use core::fmt::Write;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Formats an OpenSSH `authorized_keys` / `.pub` line: `ssh-mldsa87-p384 <base64>[ <comment>]`.
pub fn format_authorized_key(pubkey_blob: &[u8], comment: Option<&str>) -> String {
    let b64 = base64_encode(pubkey_blob, true);
    match comment {
        Some(c) if !c.is_empty() => format!("{SSH_KEY_TYPE} {b64} {c}"),
        _ => format!("{SSH_KEY_TYPE} {b64}"),
    }
}

/// Parses an OpenSSH `.pub` / `authorized_keys` line for `ssh-mldsa87-p384`.
pub fn parse_authorized_key(line: &str) -> Result<Vec<u8>, Error> {
    let mut parts = line.split_whitespace();
    let ktype = parts.next().ok_or(Error::InvalidFormat)?;
    let b64 = parts.next().ok_or(Error::InvalidFormat)?;
    if ktype != SSH_KEY_TYPE {
        return Err(Error::InvalidPublicKey);
    }
    let blob = base64_decode(b64)?;
    // Validate inner encoding as well.
    let _ = decode_ssh_pubkey(&blob)?;
    Ok(blob)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8], pad: bool) -> String {
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3f) as usize] as char);
        } else if pad {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>, Error> {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(Error::InvalidFormat);
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let decode_char = |c: u8| -> Result<u8, Error> {
            match c {
                b'A'..=b'Z' => Ok(c - b'A'),
                b'a'..=b'z' => Ok(c - b'a' + 26),
                b'0'..=b'9' => Ok(c - b'0' + 52),
                b'+' => Ok(62),
                b'/' => Ok(63),
                _ => Err(Error::InvalidFormat),
            }
        };
        let v0 = decode_char(chunk[0])?;
        let v1 = decode_char(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                out.push((v0 << 2) | (v1 >> 4));
            }
            (c2, b'=') if is_last => {
                let v2 = decode_char(c2)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            (c2, c3) => {
                let v2 = decode_char(c2)?;
                let v3 = decode_char(c3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}
