#![no_std]

//! Safe Rust wrappers around `pq-code-package/mldsa-native` v2.1.0 configured for
//! ML-DSA-87 with `MLD_CONFIG_REDUCE_RAM` and `MLD_CONFIG_NO_ASM`.

pub const SEED_BYTES: usize = 32;
pub const PUBLIC_KEY_BYTES: usize = 2592;
pub const SECRET_KEY_BYTES: usize = 4896;
pub const SIGNATURE_BYTES: usize = 4627;
pub const RND_BYTES: usize = 32;
pub const MAX_CTX_BYTES: usize = 255;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NativeError {
    ContextTooLong,
    NativeFailure(i32),
}

extern "C" {
    fn nk3_mldsa87_keypair_internal(
        pk: *mut u8,
        sk: *mut u8,
        seed: *const u8,
    ) -> core::ffi::c_int;

    fn nk3_mldsa87_signature_internal(
        sig: *mut u8,
        m: *const u8,
        mlen: usize,
        pre: *const u8,
        prelen: usize,
        rnd: *const u8,
        sk: *const u8,
        externalmu: core::ffi::c_int,
    ) -> core::ffi::c_int;

    #[cfg(feature = "verify")]
    fn nk3_mldsa87_verify(
        sig: *const u8,
        m: *const u8,
        mlen: usize,
        ctx: *const u8,
        ctxlen: usize,
        pk: *const u8,
    ) -> core::ffi::c_int;
}

/// FIPS 204 Algorithm 6 (`ML-DSA.KeyGen_internal`).
///
/// Deterministically derives `(pk_out, sk_out)` from the 32-byte `seed`.
pub fn keypair_internal(
    seed: &[u8; SEED_BYTES],
    pk_out: &mut [u8; PUBLIC_KEY_BYTES],
    sk_out: &mut [u8; SECRET_KEY_BYTES],
) -> Result<(), NativeError> {
    let rc = unsafe {
        nk3_mldsa87_keypair_internal(pk_out.as_mut_ptr(), sk_out.as_mut_ptr(), seed.as_ptr())
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(NativeError::NativeFailure(rc))
    }
}

/// FIPS 204 Algorithm 2 (`ML-DSA.Sign`) using caller-supplied 32-byte randomness `rnd`.
///
/// Builds the FIPS 204 pure-mode domain-separation prefix `0x00 || len(ctx) || ctx`
/// and invokes `ML-DSA.Sign_internal`.
pub fn sign_pure(
    sk: &[u8; SECRET_KEY_BYTES],
    msg: &[u8],
    ctx: &[u8],
    rnd: &[u8; RND_BYTES],
    sig_out: &mut [u8; SIGNATURE_BYTES],
) -> Result<(), NativeError> {
    if ctx.len() > MAX_CTX_BYTES {
        return Err(NativeError::ContextTooLong);
    }
    let mut pre = [0u8; 2 + MAX_CTX_BYTES];
    pre[0] = 0x00;
    pre[1] = ctx.len() as u8;
    pre[2..2 + ctx.len()].copy_from_slice(ctx);

    let msg_ptr = if msg.is_empty() {
        core::ptr::NonNull::<u8>::dangling().as_ptr()
    } else {
        msg.as_ptr()
    };

    let rc = unsafe {
        nk3_mldsa87_signature_internal(
            sig_out.as_mut_ptr(),
            msg_ptr,
            msg.len(),
            pre.as_ptr(),
            2 + ctx.len(),
            rnd.as_ptr(),
            sk.as_ptr(),
            0,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(NativeError::NativeFailure(rc))
    }
}

/// FIPS 204 Algorithm 3 (`ML-DSA.Verify`) for pure ML-DSA-87.
#[cfg(feature = "verify")]
pub fn verify_pure(
    pk: &[u8; PUBLIC_KEY_BYTES],
    msg: &[u8],
    ctx: &[u8],
    sig: &[u8; SIGNATURE_BYTES],
) -> bool {
    if ctx.len() > MAX_CTX_BYTES {
        return false;
    }
    let msg_ptr = if msg.is_empty() {
        core::ptr::NonNull::<u8>::dangling().as_ptr()
    } else {
        msg.as_ptr()
    };
    let ctx_ptr = if ctx.is_empty() {
        core::ptr::NonNull::<u8>::dangling().as_ptr()
    } else {
        ctx.as_ptr()
    };
    let rc = unsafe {
        nk3_mldsa87_verify(
            sig.as_ptr(),
            msg_ptr,
            msg.len(),
            ctx_ptr,
            ctx.len(),
            pk.as_ptr(),
        )
    };
    rc == 0
}
