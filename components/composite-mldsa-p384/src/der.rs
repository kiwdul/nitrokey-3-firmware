//! RFC 10073 §4.3 ASN.1 DER signature serialization for `CompositeSignatureValue`
//! (`mldsa_sig[4627] || Ecdsa-Sig-Value`).

use crate::{Error, MLDSA87_SIG_LEN, P384_SCALAR_LEN, P384_SIG_RAW_LEN};

/// Maximum length of DER-encoded `Ecdsa-Sig-Value` for P-384:
/// `30 <len<=102> 02 <len<=49> <r> 02 <len<=49> <s>` -> max `2 + 2*(2+49) = 104` bytes.
pub const MAX_P384_DER_SIG_LEN: usize = 104;

/// Maximum length of an RFC 10073 `CompositeSignatureValue`.
pub const MAX_RFC10073_SIG_LEN: usize = MLDSA87_SIG_LEN + MAX_P384_DER_SIG_LEN;

fn encode_der_positive_int(val: &[u8; P384_SCALAR_LEN], out: &mut [u8]) -> Result<usize, Error> {
    let first_nz = val.iter().position(|&b| b != 0).ok_or(Error::InvalidSignature)?;
    let sig_bytes = &val[first_nz..];
    let needs_pad = (sig_bytes[0] & 0x80) != 0;
    let body_len = sig_bytes.len() + usize::from(needs_pad);
    if out.len() < 2 + body_len {
        return Err(Error::InvalidFormat);
    }
    out[0] = 0x02; // INTEGER
    out[1] = body_len as u8;
    let mut pos = 2;
    if needs_pad {
        out[pos] = 0x00;
        pos += 1;
    }
    out[pos..pos + sig_bytes.len()].copy_from_slice(sig_bytes);
    Ok(pos + sig_bytes.len())
}

fn decode_der_positive_int(input: &[u8]) -> Result<([u8; P384_SCALAR_LEN], &[u8]), Error> {
    if input.len() < 3 || input[0] != 0x02 {
        return Err(Error::InvalidSignature);
    }
    let len = input[1] as usize;
    if len == 0 || (len & 0x80) != 0 || input.len() < 2 + len {
        return Err(Error::InvalidSignature);
    }
    let bytes = &input[2..2 + len];
    // Reject negative integers.
    if (bytes[0] & 0x80) != 0 {
        return Err(Error::InvalidSignature);
    }
    // Reject non-minimal DER INTEGER padding.
    if len > 1 && bytes[0] == 0x00 && (bytes[1] & 0x80) == 0 {
        return Err(Error::InvalidSignature);
    }
    let mag = if bytes[0] == 0x00 { &bytes[1..] } else { bytes };
    if mag.is_empty() || mag.len() > P384_SCALAR_LEN {
        return Err(Error::InvalidSignature);
    }
    let mut out = [0u8; P384_SCALAR_LEN];
    out[P384_SCALAR_LEN - mag.len()..].copy_from_slice(mag);
    Ok((out, &input[2 + len..]))
}

/// Encodes `(r, s)` as strict ASN.1 DER `Ecdsa-Sig-Value`.
pub fn encode_ecdsa_der(raw_rs: &[u8; P384_SIG_RAW_LEN], out: &mut [u8]) -> Result<usize, Error> {
    let r: &[u8; P384_SCALAR_LEN] = raw_rs[..P384_SCALAR_LEN].try_into().unwrap();
    let s: &[u8; P384_SCALAR_LEN] = raw_rs[P384_SCALAR_LEN..].try_into().unwrap();
    let mut tmp = [0u8; MAX_P384_DER_SIG_LEN];
    let r_len = encode_der_positive_int(r, &mut tmp)?;
    let s_len = encode_der_positive_int(s, &mut tmp[r_len..])?;
    let seq_body_len = r_len + s_len;
    if out.len() < 2 + seq_body_len {
        return Err(Error::InvalidFormat);
    }
    out[0] = 0x30; // SEQUENCE
    out[1] = seq_body_len as u8;
    out[2..2 + seq_body_len].copy_from_slice(&tmp[..seq_body_len]);
    Ok(2 + seq_body_len)
}

/// Decodes strict ASN.1 DER `Ecdsa-Sig-Value` into raw `(r || s)`.
pub fn decode_ecdsa_der(der: &[u8]) -> Result<[u8; P384_SIG_RAW_LEN], Error> {
    if der.len() < 8 || der[0] != 0x30 {
        return Err(Error::InvalidSignature);
    }
    let seq_len = der[1] as usize;
    if (seq_len & 0x80) != 0 || der.len() != 2 + seq_len {
        return Err(Error::InvalidSignature);
    }
    let (r, rest) = decode_der_positive_int(&der[2..])?;
    let (s, tail) = decode_der_positive_int(rest)?;
    if !tail.is_empty() {
        return Err(Error::InvalidSignature);
    }
    let mut out = [0u8; P384_SIG_RAW_LEN];
    out[..P384_SCALAR_LEN].copy_from_slice(&r);
    out[P384_SCALAR_LEN..].copy_from_slice(&s);
    Ok(out)
}

/// Encodes RFC 10073 `CompositeSignatureValue` (`mldsa_sig || DER(r, s)`).
pub fn encode_rfc10073_signature(
    mldsa_sig: &[u8; MLDSA87_SIG_LEN],
    raw_rs: &[u8; P384_SIG_RAW_LEN],
    out: &mut [u8],
) -> Result<usize, Error> {
    if out.len() < MLDSA87_SIG_LEN {
        return Err(Error::InvalidFormat);
    }
    out[..MLDSA87_SIG_LEN].copy_from_slice(mldsa_sig);
    let der_len = encode_ecdsa_der(raw_rs, &mut out[MLDSA87_SIG_LEN..])?;
    Ok(MLDSA87_SIG_LEN + der_len)
}

/// Decodes RFC 10073 `CompositeSignatureValue` into `(mldsa_sig, raw_rs)`.
pub fn decode_rfc10073_signature(
    sig: &[u8],
) -> Result<(&[u8; MLDSA87_SIG_LEN], [u8; P384_SIG_RAW_LEN]), Error> {
    if sig.len() <= MLDSA87_SIG_LEN {
        return Err(Error::InvalidSignature);
    }
    let (mldsa_bytes, der_bytes) = sig.split_at(MLDSA87_SIG_LEN);
    let mldsa_sig: &[u8; MLDSA87_SIG_LEN] = mldsa_bytes.try_into().unwrap();
    let raw_rs = decode_ecdsa_der(der_bytes)?;
    Ok((mldsa_sig, raw_rs))
}
