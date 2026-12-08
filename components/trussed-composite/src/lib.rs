#![no_std]
#![warn(trivial_casts, unused, unused_qualifications)]

//! Trussed extension interface for composite ML-DSA-87 + ECDSA P-384 (`id-MLDSA87-ECDSA-P384-SHA512`).
//!
//! This crate is independent of SSH and host transport framing (CTAPHID/CCID).
//! Large public keys (2,689 B) and signatures (4,723 B) are staged in the backend
//! and retrieved by the client application in `<= 1024`-byte chunks so every
//! Trussed request and reply fits within `trussed_core::config` limits.

pub mod backend;

use serde::{Deserialize, Serialize};
use trussed_core::{
    serde_extensions::{Extension, ExtensionClient, ExtensionResult},
    types::Bytes,
    Error,
};

pub const MAX_SLOTS: u8 = 4;
pub const MAX_CHUNK_LEN: usize = 1024;
pub const MAX_CTX_LEN: usize = composite_mldsa_p384::MAX_CTX_LEN;
pub const MAX_MESSAGE_LEN: usize = 1024 * 1024;

pub const ALG_MLDSA87_P384: u8 = 1;

/// Slot policy flags stored persistently with key metadata.
pub mod slot_flags {
    pub const REQUIRE_TOUCH: u8 = 0x01;
    pub const REQUIRE_PIN: u8 = 0x02;
    pub const SSH_EMPTY_CTX_ONLY: u8 = 0x04;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[repr(u8)]
pub enum P384BackendKind {
    Software = 0,
    Se050 = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct SlotInfo {
    pub occupied: bool,
    pub alg: u8,
    pub p384_backend: P384BackendKind,
    pub flags: u8,
    pub sign_counter: u32,
    pub pk_sha256: [u8; 32],
}

#[derive(Debug, Default)]
pub struct CompositeExtension;

impl Extension for CompositeExtension {
    type Request = CompositeRequest;
    type Reply = CompositeReply;
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum CompositeRequest {
    GetBackendInfo(request::GetBackendInfo),
    GetSlotInfo(request::GetSlotInfo),
    GenerateKey(request::GenerateKey),
    GetPublicKey(request::GetPublicKey),
    SignInit(request::SignInit),
    SignUpdate(request::SignUpdate),
    SignFinish(request::SignFinish),
    ReadOutput(request::ReadOutput),
    DeleteKey(request::DeleteKey),
    Abort(request::Abort),
    ResetAll(request::ResetAll),
}

#[derive(Debug, Deserialize, Serialize)]
pub enum CompositeReply {
    GetBackendInfo(reply::GetBackendInfo),
    GetSlotInfo(reply::GetSlotInfo),
    GenerateKey(reply::GenerateKey),
    GetPublicKey(reply::GetPublicKey),
    SignInit(reply::SignInit),
    SignUpdate(reply::SignUpdate),
    SignFinish(reply::SignFinish),
    ReadOutput(reply::ReadOutput),
    DeleteKey(reply::DeleteKey),
    Abort(reply::Abort),
    ResetAll(reply::ResetAll),
}

pub mod request {
    use super::*;

    macro_rules! impl_req {
        ($ty:ident, $var:ident) => {
            impl From<$ty> for CompositeRequest {
                fn from(v: $ty) -> Self {
                    Self::$var(v)
                }
            }
            impl TryFrom<CompositeRequest> for $ty {
                type Error = Error;
                fn try_from(v: CompositeRequest) -> Result<Self, Self::Error> {
                    match v {
                        CompositeRequest::$var(inner) => Ok(inner),
                        _ => Err(Error::InternalError),
                    }
                }
            }
        };
    }

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct GetBackendInfo {}
    impl_req!(GetBackendInfo, GetBackendInfo);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct GetSlotInfo {
        pub slot: u8,
    }
    impl_req!(GetSlotInfo, GetSlotInfo);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct GenerateKey {
        pub slot: u8,
        pub flags: u8,
    }
    impl_req!(GenerateKey, GenerateKey);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct GetPublicKey {
        pub slot: u8,
    }
    impl_req!(GetPublicKey, GetPublicKey);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct SignInit {
        pub slot: u8,
        pub ctx: Bytes<MAX_CTX_LEN>,
    }
    impl_req!(SignInit, SignInit);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct SignUpdate {
        pub session_id: u32,
        pub seq: u32,
        pub chunk: Bytes<MAX_CHUNK_LEN>,
    }
    impl_req!(SignUpdate, SignUpdate);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct SignFinish {
        pub session_id: u32,
    }
    impl_req!(SignFinish, SignFinish);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct ReadOutput {
        pub output_id: u32,
        pub offset: u16,
        pub max_len: u16,
    }
    impl_req!(ReadOutput, ReadOutput);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct DeleteKey {
        pub slot: u8,
    }
    impl_req!(DeleteKey, DeleteKey);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct Abort {}
    impl_req!(Abort, Abort);

    #[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
    pub struct ResetAll {}
    impl_req!(ResetAll, ResetAll);
}

pub mod reply {
    use super::*;

    macro_rules! impl_rep {
        ($ty:ident, $var:ident) => {
            impl From<$ty> for CompositeReply {
                fn from(v: $ty) -> Self {
                    Self::$var(v)
                }
            }
            impl TryFrom<CompositeReply> for $ty {
                type Error = Error;
                fn try_from(v: CompositeReply) -> Result<Self, Self::Error> {
                    match v {
                        CompositeReply::$var(inner) => Ok(inner),
                        _ => Err(Error::InternalError),
                    }
                }
            }
        };
    }

    #[derive(Debug, Deserialize, Serialize)]
    pub struct GetBackendInfo {
        pub max_slots: u8,
        pub p384_backend: P384BackendKind,
        pub occupied_bitmap: u8,
    }
    impl_rep!(GetBackendInfo, GetBackendInfo);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct GetSlotInfo {
        pub info: SlotInfo,
    }
    impl_rep!(GetSlotInfo, GetSlotInfo);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct GenerateKey {
        pub output_id: u32,
        pub total_len: u16,
        pub pk_sha256: [u8; 32],
        pub p384_backend: P384BackendKind,
    }
    impl_rep!(GenerateKey, GenerateKey);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct GetPublicKey {
        pub output_id: u32,
        pub total_len: u16,
        pub pk_sha256: [u8; 32],
        pub flags: u8,
        pub sign_counter: u32,
        pub p384_backend: P384BackendKind,
    }
    impl_rep!(GetPublicKey, GetPublicKey);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct SignInit {
        pub session_id: u32,
    }
    impl_rep!(SignInit, SignInit);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct SignUpdate {
        pub total_bytes: u32,
    }
    impl_rep!(SignUpdate, SignUpdate);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct SignFinish {
        pub output_id: u32,
        pub total_len: u16,
        pub sign_counter: u32,
    }
    impl_rep!(SignFinish, SignFinish);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct ReadOutput {
        pub data: Bytes<MAX_CHUNK_LEN>,
        pub remaining: u16,
    }
    impl_rep!(ReadOutput, ReadOutput);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct DeleteKey {
        pub deleted: bool,
    }
    impl_rep!(DeleteKey, DeleteKey);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct Abort {}
    impl_rep!(Abort, Abort);

    #[derive(Debug, Deserialize, Serialize)]
    pub struct ResetAll {
        pub deleted_slots: u8,
    }
    impl_rep!(ResetAll, ResetAll);
}

pub trait CompositeClient: ExtensionClient<CompositeExtension> {
    fn composite_backend_info(&mut self) -> ExtensionResult<'_, CompositeExtension, reply::GetBackendInfo, Self> {
        self.extension(request::GetBackendInfo {})
    }

    fn composite_slot_info(&mut self, slot: u8) -> ExtensionResult<'_, CompositeExtension, reply::GetSlotInfo, Self> {
        self.extension(request::GetSlotInfo { slot })
    }

    fn composite_generate_key(
        &mut self,
        slot: u8,
        flags: u8,
    ) -> ExtensionResult<'_, CompositeExtension, reply::GenerateKey, Self> {
        self.extension(request::GenerateKey { slot, flags })
    }

    fn composite_get_public_key(
        &mut self,
        slot: u8,
    ) -> ExtensionResult<'_, CompositeExtension, reply::GetPublicKey, Self> {
        self.extension(request::GetPublicKey { slot })
    }

    fn composite_sign_init(
        &mut self,
        slot: u8,
        ctx: Bytes<MAX_CTX_LEN>,
    ) -> ExtensionResult<'_, CompositeExtension, reply::SignInit, Self> {
        self.extension(request::SignInit { slot, ctx })
    }

    fn composite_sign_update(
        &mut self,
        session_id: u32,
        seq: u32,
        chunk: Bytes<MAX_CHUNK_LEN>,
    ) -> ExtensionResult<'_, CompositeExtension, reply::SignUpdate, Self> {
        self.extension(request::SignUpdate {
            session_id,
            seq,
            chunk,
        })
    }

    fn composite_sign_finish(
        &mut self,
        session_id: u32,
    ) -> ExtensionResult<'_, CompositeExtension, reply::SignFinish, Self> {
        self.extension(request::SignFinish { session_id })
    }

    fn composite_read_output(
        &mut self,
        output_id: u32,
        offset: u16,
        max_len: u16,
    ) -> ExtensionResult<'_, CompositeExtension, reply::ReadOutput, Self> {
        self.extension(request::ReadOutput {
            output_id,
            offset,
            max_len,
        })
    }

    fn composite_delete_key(
        &mut self,
        slot: u8,
    ) -> ExtensionResult<'_, CompositeExtension, reply::DeleteKey, Self> {
        self.extension(request::DeleteKey { slot })
    }

    fn composite_abort(&mut self) -> ExtensionResult<'_, CompositeExtension, reply::Abort, Self> {
        self.extension(request::Abort {})
    }

    fn composite_reset_all(
        &mut self,
    ) -> ExtensionResult<'_, CompositeExtension, reply::ResetAll, Self> {
        self.extension(request::ResetAll {})
    }
}

impl<C: ExtensionClient<CompositeExtension>> CompositeClient for C {}
