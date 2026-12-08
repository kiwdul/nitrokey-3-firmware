use composite_mldsa_p384::{
    composite_pk_sha256, composite_sign_m_prime_with_p384, mldsa87_derive_pk, p384_raw_to_sec1,
    StreamingSha512, MLDSA87_PK_LEN, MLDSA87_SEED_LEN, P384_PK_RAW_LEN, P384_PK_SEC1_LEN,
    P384_SIG_RAW_LEN, RAW_COMPOSITE_PK_LEN, RAW_COMPOSITE_SIG_LEN,
};
use littlefs2_core::{path, PathBuf};
use rand_core::RngCore as _;
use trussed::{
    service::ServiceResources,
    store::{Filestore as _, Keystore as _},
    types::CoreContext,
    Platform,
};
use trussed_core::{
    api::{reply as core_reply, request as core_request, Reply, Request},
    types::{
        Bytes, KeyId, KeySerialization, Location, Mechanism, Message, SignatureSerialization,
        StorageAttributes,
    },
    Error,
};
use zeroize::{Zeroize, Zeroizing};

use crate::{
    reply, slot_flags, CompositeReply, CompositeRequest, P384BackendKind, SlotInfo,
    ALG_MLDSA87_P384, MAX_CHUNK_LEN, MAX_CTX_LEN, MAX_MESSAGE_LEN, MAX_SLOTS,
};

const META_VERSION: u8 = 1;
const META_LEN: usize = 1 + 1 + 16 + 1 + 1 + 4 + 32; // 56 bytes

/// Abstraction over the P-384 hardware/software backend (SE050 on NK3xN/NK3AM,
/// Trussed Core software P-384 on USB/IP / NKPK / tests).
pub trait P384Provider<P: Platform> {
    fn backend_kind(&self) -> P384BackendKind;

    fn handle_request(
        &mut self,
        core_ctx: &mut CoreContext,
        request: &Request,
        resources: &mut ServiceResources<P>,
    ) -> Result<Reply, Error>;
}

/// Default P-384 provider backed by Trussed Core software `Mechanism::P384`.
pub struct CoreP384Provider;

impl<P: Platform> P384Provider<P> for CoreP384Provider {
    fn backend_kind(&self) -> P384BackendKind {
        P384BackendKind::Software
    }

    fn handle_request(
        &mut self,
        core_ctx: &mut CoreContext,
        request: &Request,
        resources: &mut ServiceResources<P>,
    ) -> Result<Reply, Error> {
        resources.reply_to(core_ctx, request)
    }
}

/// Zero-sized per-endpoint context (the single shared session/output buffer lives in
/// [`CompositeBackend`] so we do not duplicate 4.7 KiB across every Trussed client endpoint).
#[derive(Default)]
pub struct CompositeContext;

struct SigningSession {
    client_id: PathBuf,
    session_id: u32,
    slot: u8,
    ctx: Bytes<MAX_CTX_LEN>,
    next_seq: u32,
    hasher: StreamingSha512,
}

struct OutputBuffer {
    client_id: PathBuf,
    output_id: u32,
    len: u16,
    data: [u8; RAW_COMPOSITE_SIG_LEN],
}

impl Drop for OutputBuffer {
    fn drop(&mut self) {
        self.data.zeroize();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct SlotMeta {
    version: u8,
    alg: u8,
    p384_key_id: [u8; 16],
    p384_backend: u8,
    flags: u8,
    sign_counter: u32,
    pk_sha256: [u8; 32],
}

impl SlotMeta {
    fn encode(&self) -> [u8; META_LEN] {
        let mut out = [0u8; META_LEN];
        out[0] = self.version;
        out[1] = self.alg;
        out[2..18].copy_from_slice(&self.p384_key_id);
        out[18] = self.p384_backend;
        out[19] = self.flags;
        out[20..24].copy_from_slice(&self.sign_counter.to_be_bytes());
        out[24..56].copy_from_slice(&self.pk_sha256);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != META_LEN || bytes[0] != META_VERSION || bytes[1] != ALG_MLDSA87_P384 {
            return Err(Error::InvalidSerializedRequest);
        }
        let mut p384_key_id = [0u8; 16];
        p384_key_id.copy_from_slice(&bytes[2..18]);
        let p384_backend = bytes[18];
        if p384_backend > 1 {
            return Err(Error::InvalidSerializedRequest);
        }
        let flags = bytes[19];
        let sign_counter = u32::from_be_bytes(bytes[20..24].try_into().unwrap());
        let mut pk_sha256 = [0u8; 32];
        pk_sha256.copy_from_slice(&bytes[24..56]);
        Ok(Self {
            version: bytes[0],
            alg: bytes[1],
            p384_key_id,
            p384_backend,
            flags,
            sign_counter,
            pk_sha256,
        })
    }

    fn key_id(&self) -> KeyId {
        KeyId::from_value(u128::from_be_bytes(self.p384_key_id))
    }

    fn backend_kind(&self) -> P384BackendKind {
        if self.p384_backend == P384BackendKind::Se050 as u8 {
            P384BackendKind::Se050
        } else {
            P384BackendKind::Software
        }
    }

    fn to_slot_info(&self) -> SlotInfo {
        SlotInfo {
            occupied: true,
            alg: self.alg,
            p384_backend: self.backend_kind(),
            flags: self.flags,
            sign_counter: self.sign_counter,
            pk_sha256: self.pk_sha256,
        }
    }
}

pub struct CompositeBackend {
    session: Option<SigningSession>,
    output: Option<OutputBuffer>,
    next_id: u32,
}

impl Default for CompositeBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl CompositeBackend {
    pub const fn new() -> Self {
        Self {
            session: None,
            output: None,
            next_id: 1,
        }
    }

    fn alloc_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        if self.next_id == 0 {
            self.next_id = 1;
        }
        id
    }

    fn seed_path(slot: u8) -> PathBuf {
        match slot {
            0 => PathBuf::from(path!("comp_seed_0")),
            1 => PathBuf::from(path!("comp_seed_1")),
            2 => PathBuf::from(path!("comp_seed_2")),
            3 => PathBuf::from(path!("comp_seed_3")),
            _ => unreachable!(),
        }
    }

    fn meta_path(slot: u8) -> PathBuf {
        match slot {
            0 => PathBuf::from(path!("comp_meta_0")),
            1 => PathBuf::from(path!("comp_meta_1")),
            2 => PathBuf::from(path!("comp_meta_2")),
            3 => PathBuf::from(path!("comp_meta_3")),
            _ => unreachable!(),
        }
    }

    fn validate_slot(slot: u8) -> Result<(), Error> {
        if slot >= MAX_SLOTS {
            Err(Error::MechanismParamInvalid)
        } else {
            Ok(())
        }
    }

    fn clear_session_and_output(&mut self) {
        self.session = None;
        self.output = None;
    }

    fn alloc_output_slot(
        &mut self,
        client_id: &PathBuf,
        len: usize,
    ) -> (u32, &mut [u8; RAW_COMPOSITE_SIG_LEN]) {
        self.output = None;
        let output_id = self.alloc_id();
        let out = self.output.insert(OutputBuffer {
            client_id: client_id.clone(),
            output_id,
            len: len as u16,
            data: [0u8; RAW_COMPOSITE_SIG_LEN],
        });
        (output_id, &mut out.data)
    }

    fn load_slot<P: Platform>(
        slot: u8,
        core_ctx: &CoreContext,
        resources: &mut ServiceResources<P>,
    ) -> Result<(SlotMeta, Zeroizing<[u8; MLDSA87_SEED_LEN]>), Error> {
        Self::validate_slot(slot)?;
        let mut fs = resources.filestore(core_ctx.path.clone());
        let meta_path = Self::meta_path(slot);
        let seed_path = Self::seed_path(slot);
        if !fs.exists(&meta_path, Location::Internal) {
            return Err(Error::NoSuchKey);
        }
        let meta_bytes: Bytes<META_LEN> = fs.read(&meta_path, Location::Internal)?;
        let meta = SlotMeta::decode(&meta_bytes)?;
        if !fs.exists(&seed_path, Location::Internal) {
            // Inconsistent / interrupted state: fail closed.
            return Err(Error::NoSuchKey);
        }
        let mut seed_bytes: Bytes<MLDSA87_SEED_LEN> = fs.read(&seed_path, Location::Internal)?;
        if seed_bytes.len() != MLDSA87_SEED_LEN {
            seed_bytes.zeroize();
            return Err(Error::NoSuchKey);
        }
        let mut seed = Zeroizing::new([0u8; MLDSA87_SEED_LEN]);
        seed.copy_from_slice(&seed_bytes);
        seed_bytes.zeroize();
        Ok((meta, seed))
    }

    fn wipe_and_remove_seed<P: Platform>(
        slot: u8,
        core_ctx: &CoreContext,
        resources: &mut ServiceResources<P>,
    ) {
        let mut fs = resources.filestore(core_ctx.path.clone());
        let seed_path = Self::seed_path(slot);
        if fs.exists(&seed_path, Location::Internal) {
            let zeros = [0u8; MLDSA87_SEED_LEN];
            let _ = fs.write(&seed_path, Location::Internal, &zeros);
            let _ = fs.remove_file(&seed_path, Location::Internal);
        }
    }

    fn p384_generate<P: Platform>(
        p384: &mut impl P384Provider<P>,
        core_ctx: &mut CoreContext,
        resources: &mut ServiceResources<P>,
    ) -> Result<KeyId, Error> {
        let req = Request::GenerateKey(core_request::GenerateKey {
            mechanism: Mechanism::P384,
            attributes: StorageAttributes::new().set_persistence(Location::Internal),
        });
        match p384.handle_request(core_ctx, &req, resources)? {
            Reply::GenerateKey(core_reply::GenerateKey { key }) => Ok(key),
            _ => Err(Error::InternalError),
        }
    }

    fn p384_delete<P: Platform>(
        p384: &mut impl P384Provider<P>,
        core_ctx: &mut CoreContext,
        resources: &mut ServiceResources<P>,
        key: KeyId,
    ) -> Result<(), Error> {
        let req = Request::Delete(core_request::Delete { key });
        match p384.handle_request(core_ctx, &req, resources)? {
            Reply::Delete(_) => Ok(()),
            _ => Err(Error::InternalError),
        }
    }

    fn p384_derive_pubkey<P: Platform>(
        p384: &mut impl P384Provider<P>,
        core_ctx: &mut CoreContext,
        resources: &mut ServiceResources<P>,
        private_key: KeyId,
    ) -> Result<[u8; P384_PK_SEC1_LEN], Error> {
        let derive_req = Request::DeriveKey(core_request::DeriveKey {
            mechanism: Mechanism::P384,
            base_key: private_key,
            additional_data: None,
            attributes: StorageAttributes::new().set_persistence(Location::Volatile),
        });
        let pub_key_id = match p384.handle_request(core_ctx, &derive_req, resources)? {
            Reply::DeriveKey(core_reply::DeriveKey { key }) => key,
            _ => return Err(Error::InternalError),
        };

        let ser_req = Request::SerializeKey(core_request::SerializeKey {
            mechanism: Mechanism::P384,
            key: pub_key_id,
            format: KeySerialization::Raw,
        });
        let ser_res = p384.handle_request(core_ctx, &ser_req, resources);

        // Always delete the temporary volatile public key from core keystore
        // (both SE050 and Core store derived public keys in core_keystore).
        if let Ok(ks) = resources.keystore(core_ctx.path.clone()) {
            let _ = ks.delete_key(&pub_key_id);
        }

        let Reply::SerializeKey(core_reply::SerializeKey { serialized_key }) = ser_res? else {
            return Err(Error::InternalError);
        };
        let raw: [u8; P384_PK_RAW_LEN] = serialized_key
            .as_slice()
            .try_into()
            .map_err(|_| Error::InternalError)?;
        Ok(p384_raw_to_sec1(&raw))
    }

    fn p384_sign_prehash<P: Platform>(
        p384: &mut impl P384Provider<P>,
        core_ctx: &mut CoreContext,
        resources: &mut ServiceResources<P>,
        private_key: KeyId,
        digest: &[u8; 48],
    ) -> Result<[u8; P384_SIG_RAW_LEN], Error> {
        let msg = Message::try_from(digest.as_slice()).map_err(|_| Error::InternalError)?;
        let req = Request::Sign(core_request::Sign {
            mechanism: Mechanism::P384Prehashed,
            key: private_key,
            message: msg,
            format: SignatureSerialization::Raw,
        });
        match p384.handle_request(core_ctx, &req, resources)? {
            Reply::Sign(core_reply::Sign { signature }) => signature
                .as_slice()
                .try_into()
                .map_err(|_| Error::InternalError),
            _ => Err(Error::InternalError),
        }
    }

    /// Dispatches a `CompositeRequest` using the provided `P384Provider`.
    pub fn handle_request<P: Platform>(
        &mut self,
        core_ctx: &mut CoreContext,
        request: &CompositeRequest,
        resources: &mut ServiceResources<P>,
        p384: &mut impl P384Provider<P>,
    ) -> Result<CompositeReply, Error> {
        match request {
            CompositeRequest::GetBackendInfo(_) => {
                let mut fs = resources.filestore(core_ctx.path.clone());
                let mut bitmap = 0u8;
                for slot in 0..MAX_SLOTS {
                    if fs.exists(&Self::meta_path(slot), Location::Internal)
                        && fs.exists(&Self::seed_path(slot), Location::Internal)
                    {
                        bitmap |= 1 << slot;
                    }
                }
                Ok(reply::GetBackendInfo {
                    max_slots: MAX_SLOTS,
                    p384_backend: p384.backend_kind(),
                    occupied_bitmap: bitmap,
                }
                .into())
            }
            CompositeRequest::GetSlotInfo(req) => {
                Self::validate_slot(req.slot)?;
                let mut fs = resources.filestore(core_ctx.path.clone());
                let meta_path = Self::meta_path(req.slot);
                let seed_path = Self::seed_path(req.slot);
                if !fs.exists(&meta_path, Location::Internal) || !fs.exists(&seed_path, Location::Internal) {
                    return Ok(reply::GetSlotInfo {
                        info: SlotInfo {
                            occupied: false,
                            alg: 0,
                            p384_backend: p384.backend_kind(),
                            flags: 0,
                            sign_counter: 0,
                            pk_sha256: [0u8; 32],
                        },
                    }
                    .into());
                }
                let meta_bytes: Bytes<META_LEN> = fs.read(&meta_path, Location::Internal)?;
                let meta = SlotMeta::decode(&meta_bytes)?;
                Ok(reply::GetSlotInfo {
                    info: meta.to_slot_info(),
                }
                .into())
            }
            CompositeRequest::GenerateKey(req) => {
                Self::validate_slot(req.slot)?;
                let meta_path = Self::meta_path(req.slot);
                let seed_path = Self::seed_path(req.slot);
                {
                    let mut fs = resources.filestore(core_ctx.path.clone());
                    if fs.exists(&meta_path, Location::Internal) {
                        return Err(Error::WrongKeyKind);
                    }
                }
                // Clean up any orphaned seed from an interrupted prior GenerateKey.
                Self::wipe_and_remove_seed(req.slot, core_ctx, resources);

                let mut seed = Zeroizing::new([0u8; MLDSA87_SEED_LEN]);
                {
                    let mut rng = resources.rng()?;
                    rng.try_fill_bytes(&mut *seed)
                        .map_err(|_| Error::EntropyMalfunction)?;
                }

                let p384_key_id = Self::p384_generate(p384, core_ctx, resources)?;
                let q_sec1 = match Self::p384_derive_pubkey(p384, core_ctx, resources, p384_key_id) {
                    Ok(q) => q,
                    Err(e) => {
                        let _ = Self::p384_delete(p384, core_ctx, resources, p384_key_id);
                        return Err(e);
                    }
                };

                let (output_id, buf) = self.alloc_output_slot(&core_ctx.path, RAW_COMPOSITE_PK_LEN);
                let mldsa_pk_arr: &mut [u8; MLDSA87_PK_LEN] =
                    (&mut buf[..MLDSA87_PK_LEN]).try_into().unwrap();
                if mldsa87_derive_pk(&seed, mldsa_pk_arr).is_err() {
                    self.output = None;
                    let _ = Self::p384_delete(p384, core_ctx, resources, p384_key_id);
                    return Err(Error::FunctionFailed);
                }
                buf[MLDSA87_PK_LEN..RAW_COMPOSITE_PK_LEN].copy_from_slice(&q_sec1);

                let pk_sha256 = composite_pk_sha256(
                    (&buf[..MLDSA87_PK_LEN]).try_into().unwrap(),
                    &q_sec1,
                );

                {
                    let mut fs = resources.filestore(core_ctx.path.clone());
                    if let Err(e) = fs.write(&seed_path, Location::Internal, &*seed) {
                        drop(fs);
                        self.output = None;
                        let _ = Self::p384_delete(p384, core_ctx, resources, p384_key_id);
                        return Err(e);
                    }
                }

                let backend_kind = p384.backend_kind();
                let meta = SlotMeta {
                    version: META_VERSION,
                    alg: ALG_MLDSA87_P384,
                    p384_key_id: p384_key_id.value().to_be_bytes(),
                    p384_backend: backend_kind as u8,
                    flags: req.flags,
                    sign_counter: 0,
                    pk_sha256,
                };
                {
                    let mut fs = resources.filestore(core_ctx.path.clone());
                    if let Err(e) = fs.write(&meta_path, Location::Internal, &meta.encode()) {
                        drop(fs);
                        self.output = None;
                        Self::wipe_and_remove_seed(req.slot, core_ctx, resources);
                        let _ = Self::p384_delete(p384, core_ctx, resources, p384_key_id);
                        return Err(e);
                    }
                }

                Ok(reply::GenerateKey {
                    output_id,
                    total_len: RAW_COMPOSITE_PK_LEN as u16,
                    pk_sha256,
                    p384_backend: backend_kind,
                }
                .into())
            }
            CompositeRequest::GetPublicKey(req) => {
                let (meta, seed) = Self::load_slot(req.slot, core_ctx, resources)?;
                let q_sec1 = Self::p384_derive_pubkey(p384, core_ctx, resources, meta.key_id())?;
                let (output_id, buf) = self.alloc_output_slot(&core_ctx.path, RAW_COMPOSITE_PK_LEN);
                let mldsa_pk_arr: &mut [u8; MLDSA87_PK_LEN] =
                    (&mut buf[..MLDSA87_PK_LEN]).try_into().unwrap();
                if mldsa87_derive_pk(&seed, mldsa_pk_arr).is_err() {
                    self.output = None;
                    return Err(Error::FunctionFailed);
                }
                buf[MLDSA87_PK_LEN..RAW_COMPOSITE_PK_LEN].copy_from_slice(&q_sec1);

                let digest = composite_pk_sha256(
                    (&buf[..MLDSA87_PK_LEN]).try_into().unwrap(),
                    &q_sec1,
                );
                if digest != meta.pk_sha256 {
                    self.output = None;
                    return Err(Error::InternalError);
                }

                Ok(reply::GetPublicKey {
                    output_id,
                    total_len: RAW_COMPOSITE_PK_LEN as u16,
                    pk_sha256: meta.pk_sha256,
                    flags: meta.flags,
                    sign_counter: meta.sign_counter,
                    p384_backend: meta.backend_kind(),
                }
                .into())
            }
            CompositeRequest::SignInit(req) => {
                if self.session.is_some() {
                    return Err(Error::InvalidSerializedRequest);
                }
                let (meta, _seed) = Self::load_slot(req.slot, core_ctx, resources)?;
                if (meta.flags & slot_flags::SSH_EMPTY_CTX_ONLY) != 0 && !req.ctx.is_empty() {
                    return Err(Error::MechanismParamInvalid);
                }
                let session_id = self.alloc_id();
                self.session = Some(SigningSession {
                    client_id: core_ctx.path.clone(),
                    session_id,
                    slot: req.slot,
                    ctx: req.ctx.clone(),
                    next_seq: 0,
                    hasher: StreamingSha512::new(),
                });
                Ok(reply::SignInit { session_id }.into())
            }
            CompositeRequest::SignUpdate(req) => {
                let Some(session) = self.session.as_mut() else {
                    return Err(Error::ObjectHandleInvalid);
                };
                if session.client_id != core_ctx.path || session.session_id != req.session_id {
                    return Err(Error::ObjectHandleInvalid);
                }
                if req.seq != session.next_seq {
                    return Err(Error::InvalidSerializedRequest);
                }
                let new_total = session
                    .hasher
                    .total_len()
                    .checked_add(req.chunk.len())
                    .ok_or(Error::MechanismParamInvalid)?;
                if new_total > MAX_MESSAGE_LEN {
                    return Err(Error::MechanismParamInvalid);
                }
                session.hasher.update(&req.chunk);
                session.next_seq = session.next_seq.wrapping_add(1);
                Ok(reply::SignUpdate {
                    total_bytes: session.hasher.total_len() as u32,
                }
                .into())
            }
            CompositeRequest::SignFinish(req) => {
                let Some(session) = self.session.take() else {
                    return Err(Error::ObjectHandleInvalid);
                };
                if session.client_id != core_ctx.path || session.session_id != req.session_id {
                    // Put session back? No: invalid session_id from same/different client shouldn't kill valid session.
                    self.session = Some(session);
                    return Err(Error::ObjectHandleInvalid);
                }

                let m_prime = session
                    .hasher
                    .finalize_m_prime(&session.ctx)
                    .map_err(|_| Error::MechanismParamInvalid)?;

                let (mut meta, seed) = Self::load_slot(session.slot, core_ctx, resources)?;
                let mut rnd = Zeroizing::new([0u8; 32]);
                {
                    let mut rng = resources.rng()?;
                    rng.try_fill_bytes(&mut *rnd)
                        .map_err(|_| Error::EntropyMalfunction)?;
                }

                let p384_key_id = meta.key_id();
                let (output_id, sig_buf) =
                    self.alloc_output_slot(&core_ctx.path, RAW_COMPOSITE_SIG_LEN);
                if let Err(e) = composite_sign_m_prime_with_p384(
                    &seed,
                    &m_prime,
                    &rnd,
                    sig_buf,
                    |digest| {
                        Self::p384_sign_prehash(p384, core_ctx, resources, p384_key_id, digest)
                    },
                ) {
                    self.output = None;
                    return Err(match e {
                        composite_mldsa_p384::EitherError::Composite(_) => Error::FunctionFailed,
                        composite_mldsa_p384::EitherError::P384(err) => err,
                    });
                }

                meta.sign_counter = meta.sign_counter.saturating_add(1);
                {
                    let mut fs = resources.filestore(core_ctx.path.clone());
                    if let Err(e) =
                        fs.write(&Self::meta_path(session.slot), Location::Internal, &meta.encode())
                    {
                        drop(fs);
                        self.output = None;
                        return Err(e);
                    }
                }

                Ok(reply::SignFinish {
                    output_id,
                    total_len: RAW_COMPOSITE_SIG_LEN as u16,
                    sign_counter: meta.sign_counter,
                }
                .into())
            }
            CompositeRequest::ReadOutput(req) => {
                let Some(out) = self.output.as_ref() else {
                    return Err(Error::ObjectHandleInvalid);
                };
                if out.client_id != core_ctx.path || out.output_id != req.output_id {
                    return Err(Error::ObjectHandleInvalid);
                }
                let offset = usize::from(req.offset);
                let total = usize::from(out.len);
                if offset >= total {
                    return Err(Error::MechanismParamInvalid);
                }
                let max_len = usize::from(req.max_len).min(MAX_CHUNK_LEN);
                if max_len == 0 {
                    return Err(Error::MechanismParamInvalid);
                }
                let end = (offset + max_len).min(total);
                let data = Bytes::try_from(&out.data[offset..end]).map_err(|_| Error::InternalError)?;
                let remaining = (total - end) as u16;
                if remaining == 0 {
                    self.output = None; // Drop zeroizes buffer.
                }
                Ok(reply::ReadOutput { data, remaining }.into())
            }
            CompositeRequest::DeleteKey(req) => {
                Self::validate_slot(req.slot)?;
                if self.session.as_ref().is_some_and(|s| s.slot == req.slot) {
                    self.session = None;
                }
                let meta_path = Self::meta_path(req.slot);
                let mut deleted = false;
                let p384_key = {
                    let mut fs = resources.filestore(core_ctx.path.clone());
                    if fs.exists(&meta_path, Location::Internal) {
                        let meta_bytes: Bytes<META_LEN> = fs.read(&meta_path, Location::Internal)?;
                        let meta = SlotMeta::decode(&meta_bytes).ok();
                        let _ = fs.remove_file(&meta_path, Location::Internal);
                        deleted = true;
                        meta.map(|m| m.key_id())
                    } else {
                        None
                    }
                };
                Self::wipe_and_remove_seed(req.slot, core_ctx, resources);
                if let Some(key_id) = p384_key {
                    let _ = Self::p384_delete(p384, core_ctx, resources, key_id);
                }
                Ok(reply::DeleteKey { deleted }.into())
            }
            CompositeRequest::Abort(_) => {
                self.clear_session_and_output();
                Ok(reply::Abort {}.into())
            }
            CompositeRequest::ResetAll(_) => {
                self.clear_session_and_output();
                let mut deleted_slots = 0u8;
                for slot in 0..MAX_SLOTS {
                    let meta_path = Self::meta_path(slot);
                    let p384_key = {
                        let mut fs = resources.filestore(core_ctx.path.clone());
                        if fs.exists(&meta_path, Location::Internal) {
                            let meta = fs
                                .read::<META_LEN>(&meta_path, Location::Internal)
                                .ok()
                                .and_then(|b| SlotMeta::decode(&b).ok());
                            let _ = fs.remove_file(&meta_path, Location::Internal);
                            deleted_slots += 1;
                            meta.map(|m| m.key_id())
                        } else {
                            None
                        }
                    };
                    Self::wipe_and_remove_seed(slot, core_ctx, resources);
                    if let Some(key_id) = p384_key {
                        let _ = Self::p384_delete(p384, core_ctx, resources, key_id);
                    }
                }
                Ok(reply::ResetAll { deleted_slots }.into())
            }
        }
    }
}
