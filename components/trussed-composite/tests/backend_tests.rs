use core::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use composite_mldsa_p384::{
    composite_pk_sha256, composite_verify_raw, mldsa87_verify_m_prime, p384_verify_m_prime,
    ssh::{encode_ssh_pubkey, encode_ssh_signature, verify_ssh_signature},
    StreamingSha512, MLDSA87_PK_LEN, MLDSA87_SEED_LEN, MLDSA87_SIG_LEN, P384_PK_SEC1_LEN,
    RAW_COMPOSITE_PK_LEN, RAW_COMPOSITE_SIG_LEN,
};
use littlefs2_core::path;
use trussed::{
    backend::BackendId,
    platform::Platform,
    serde_extensions::{ExtensionDispatch, ExtensionId},
    service::ServiceResources,
    types::{Context, CoreContext},
    virt::{self, StoreConfig},
};
use trussed_composite::{
    backend::{CompositeBackend, CompositeContext, CoreP384Provider, P384Provider},
    slot_flags, CompositeClient, CompositeExtension, P384BackendKind, MAX_CHUNK_LEN, MAX_SLOTS,
};
use trussed_core::{
    api::{reply, request, Reply, Request},
    serde_extensions::Extension as _,
    syscall, try_syscall,
    types::{Bytes, Location},
    Error, FilesystemClient as _,
};

#[derive(Clone, Copy)]
enum TestBackendId {
    Composite,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum TestExtensionId {
    Composite = 9,
}

impl From<TestExtensionId> for u8 {
    fn from(value: TestExtensionId) -> Self {
        value as u8
    }
}

impl TryFrom<u8> for TestExtensionId {
    type Error = Error;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        if value == 9 {
            Ok(Self::Composite)
        } else {
            Err(Error::RequestNotAvailable)
        }
    }
}

#[derive(Default)]
struct FaultFlags {
    fail_p384_generate: AtomicBool,
    fail_p384_derive: AtomicBool,
    fail_p384_sign: AtomicBool,
}

struct MockableP384Provider {
    faults: Arc<FaultFlags>,
}

impl<P: Platform> P384Provider<P> for MockableP384Provider {
    fn backend_kind(&self) -> P384BackendKind {
        P384BackendKind::Software
    }

    fn handle_request(
        &mut self,
        core_ctx: &mut CoreContext,
        request: &Request,
        resources: &mut ServiceResources<P>,
    ) -> Result<Reply, Error> {
        match request {
            Request::GenerateKey(_) if self.faults.fail_p384_generate.load(Ordering::SeqCst) => {
                return Err(Error::FunctionFailed);
            }
            Request::SerializeKey(_) | Request::DeriveKey(_)
                if self.faults.fail_p384_derive.load(Ordering::SeqCst) =>
            {
                return Err(Error::FunctionFailed);
            }
            Request::Sign(_) if self.faults.fail_p384_sign.load(Ordering::SeqCst) => {
                return Err(Error::FunctionFailed);
            }
            _ => {}
        }
        CoreP384Provider.handle_request(core_ctx, request, resources)
    }
}

struct TestDispatch {
    composite: CompositeBackend,
    faults: Arc<FaultFlags>,
}

impl Default for TestDispatch {
    fn default() -> Self {
        Self {
            composite: CompositeBackend::new(),
            faults: Arc::new(FaultFlags::default()),
        }
    }
}

impl ExtensionId<CompositeExtension> for TestDispatch {
    type Id = TestExtensionId;
    const ID: Self::Id = TestExtensionId::Composite;
}

impl ExtensionDispatch for TestDispatch {
    type BackendId = TestBackendId;
    type Context = CompositeContext;
    type ExtensionId = TestExtensionId;

    fn extension_request<P: Platform>(
        &mut self,
        backend: &Self::BackendId,
        extension: &Self::ExtensionId,
        ctx: &mut Context<Self::Context>,
        request: &request::SerdeExtension,
        resources: &mut ServiceResources<P>,
    ) -> Result<reply::SerdeExtension, Error> {
        match (backend, extension) {
            (TestBackendId::Composite, TestExtensionId::Composite) => {
                let req = CompositeExtension::deserialize_request(request)?;
                let mut provider = MockableP384Provider {
                    faults: Arc::clone(&self.faults),
                };
                let rep = self.composite.handle_request(
                    &mut ctx.core,
                    &req,
                    resources,
                    &mut provider,
                )?;
                CompositeExtension::serialize_reply(&rep)
            }
        }
    }
}

const BACKENDS: &[BackendId<TestBackendId>] =
    &[BackendId::Custom(TestBackendId::Composite), BackendId::Core];

fn with_client<F: FnOnce(&mut virt::Client<'_, TestDispatch>, Arc<FaultFlags>)>(f: F) {
    let dispatch = TestDispatch::default();
    let faults = Arc::clone(&dispatch.faults);
    virt::with_platform(StoreConfig::ram(), |platform| {
        platform.run_client_with_backends("compsig", dispatch, BACKENDS, |mut client| {
            f(&mut client, faults);
        });
    });
}

fn read_all_output(
    client: &mut virt::Client<'_, TestDispatch>,
    output_id: u32,
    total_len: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(usize::from(total_len));
    let mut offset = 0u16;
    loop {
        let rep = syscall!(client.composite_read_output(output_id, offset, MAX_CHUNK_LEN as u16));
        out.extend_from_slice(&rep.data);
        offset = offset.checked_add(rep.data.len() as u16).unwrap();
        if rep.remaining == 0 {
            assert_eq!(offset, total_len);
            return out;
        }
    }
}

#[test]
fn full_lifecycle_sign_and_verify() {
    with_client(|client, _faults| {
        let info = syscall!(client.composite_backend_info());
        assert_eq!(info.max_slots, MAX_SLOTS);
        assert_eq!(info.occupied_bitmap, 0);
        assert_eq!(info.p384_backend, P384BackendKind::Software);

        let slot_empty = syscall!(client.composite_slot_info(0));
        assert!(!slot_empty.info.occupied);

        let gen = syscall!(client.composite_generate_key(0, slot_flags::REQUIRE_TOUCH));
        assert_eq!(gen.total_len as usize, RAW_COMPOSITE_PK_LEN);
        let pk_raw = read_all_output(client, gen.output_id, gen.total_len);
        assert_eq!(pk_raw.len(), RAW_COMPOSITE_PK_LEN);

        // Reading a consumed output buffer must fail closed.
        assert_eq!(
            try_syscall!(client.composite_read_output(gen.output_id, 0, 64)).unwrap_err(),
            Error::ObjectHandleInvalid
        );

        let mldsa_pk: &[u8; MLDSA87_PK_LEN] = pk_raw[..MLDSA87_PK_LEN].try_into().unwrap();
        let p384_pk: &[u8; P384_PK_SEC1_LEN] = pk_raw[MLDSA87_PK_LEN..].try_into().unwrap();
        assert_eq!(gen.pk_sha256, composite_pk_sha256(mldsa_pk, p384_pk));

        let pk_rep = syscall!(client.composite_get_public_key(0));
        let pk_raw_2 = read_all_output(client, pk_rep.output_id, pk_rep.total_len);
        assert_eq!(pk_raw, pk_raw_2);
        assert_eq!(pk_rep.sign_counter, 0);
        assert_eq!(pk_rep.flags, slot_flags::REQUIRE_TOUCH);

        // Sign a > 2500-byte message across multiple chunks with non-empty ctx.
        let message = vec![0xA5u8; 2560];
        let ctx_bytes = b"test-context";
        let ctx = Bytes::try_from(ctx_bytes.as_slice()).unwrap();
        let init = syscall!(client.composite_sign_init(0, ctx));
        for (seq, chunk) in message.chunks(MAX_CHUNK_LEN).enumerate() {
            let chunk_b = Bytes::try_from(chunk).unwrap();
            let up = syscall!(client.composite_sign_update(init.session_id, seq as u32, chunk_b));
            assert_eq!(
                up.total_bytes as usize,
                ((seq + 1) * MAX_CHUNK_LEN).min(message.len())
            );
        }
        let fin = syscall!(client.composite_sign_finish(init.session_id));
        assert_eq!(fin.total_len as usize, RAW_COMPOSITE_SIG_LEN);
        assert_eq!(fin.sign_counter, 1);

        let sig_raw = read_all_output(client, fin.output_id, fin.total_len);
        assert_eq!(sig_raw.len(), RAW_COMPOSITE_SIG_LEN);
        let sig_arr: &[u8; RAW_COMPOSITE_SIG_LEN] = sig_raw.as_slice().try_into().unwrap();

        assert!(composite_verify_raw(
            mldsa_pk, p384_pk, &message, ctx_bytes, sig_arr
        ));

        // Negative verification checks: tampered message, context, or either component signature.
        let mut bad_msg = message.clone();
        bad_msg[100] ^= 0x01;
        assert!(!composite_verify_raw(
            mldsa_pk, p384_pk, &bad_msg, ctx_bytes, sig_arr
        ));

        assert!(!composite_verify_raw(
            mldsa_pk,
            p384_pk,
            &message,
            b"wrong-context",
            sig_arr
        ));

        let mut bad_sig_mldsa = *sig_arr;
        bad_sig_mldsa[42] ^= 0x01;
        assert!(!composite_verify_raw(
            mldsa_pk,
            p384_pk,
            &message,
            ctx_bytes,
            &bad_sig_mldsa
        ));

        let mut bad_sig_p384 = *sig_arr;
        let last = bad_sig_p384.len() - 1;
        bad_sig_p384[last] ^= 0x01;
        assert!(!composite_verify_raw(
            mldsa_pk,
            p384_pk,
            &message,
            ctx_bytes,
            &bad_sig_p384
        ));

        // SSH-compatible empty-context signature verification path.
        let init2 = syscall!(client.composite_sign_init(0, Bytes::new()));
        syscall!(client.composite_sign_update(
            init2.session_id,
            0,
            Bytes::try_from(b"ssh-auth-payload".as_slice()).unwrap()
        ));
        let fin2 = syscall!(client.composite_sign_finish(init2.session_id));
        assert_eq!(fin2.sign_counter, 2);
        let sig2 = read_all_output(client, fin2.output_id, fin2.total_len);
        let mldsa_sig2: &[u8; MLDSA87_SIG_LEN] = sig2[..MLDSA87_SIG_LEN].try_into().unwrap();
        let p384_sig2: &[u8; 96] = sig2[MLDSA87_SIG_LEN..].try_into().unwrap();
        let ssh_pk = encode_ssh_pubkey(mldsa_pk, p384_pk).unwrap();
        let ssh_sig = encode_ssh_signature(mldsa_sig2, p384_sig2).unwrap();
        assert!(verify_ssh_signature(&ssh_pk, b"ssh-auth-payload", &ssh_sig));

        let info_after = syscall!(client.composite_backend_info());
        assert_eq!(info_after.occupied_bitmap, 0b0001);

        let del = syscall!(client.composite_delete_key(0));
        assert!(del.deleted);
        assert_eq!(
            try_syscall!(client.composite_get_public_key(0)).unwrap_err(),
            Error::NoSuchKey
        );
        let del_again = syscall!(client.composite_delete_key(0));
        assert!(!del_again.deleted);
    });
}

#[test]
fn slot_policies_sessions_and_reset_all() {
    with_client(|client, _faults| {
        // Invalid slot rejected everywhere.
        assert_eq!(
            try_syscall!(client.composite_slot_info(MAX_SLOTS)).unwrap_err(),
            Error::MechanismParamInvalid
        );
        assert_eq!(
            try_syscall!(client.composite_generate_key(MAX_SLOTS, 0)).unwrap_err(),
            Error::MechanismParamInvalid
        );
        assert_eq!(
            try_syscall!(client.composite_delete_key(MAX_SLOTS)).unwrap_err(),
            Error::MechanismParamInvalid
        );

        let gen = syscall!(client.composite_generate_key(1, slot_flags::SSH_EMPTY_CTX_ONLY));
        let _ = read_all_output(client, gen.output_id, gen.total_len);

        // Overwriting occupied slot fails.
        assert_eq!(
            try_syscall!(client.composite_generate_key(1, 0)).unwrap_err(),
            Error::WrongKeyKind
        );

        // Non-empty context rejected when SSH_EMPTY_CTX_ONLY is set.
        assert_eq!(
            try_syscall!(client.composite_sign_init(
                1,
                Bytes::try_from(b"ctx".as_slice()).unwrap()
            ))
            .unwrap_err(),
            Error::MechanismParamInvalid
        );

        // Start valid session, test concurrency / wrong session / out-of-order seq / abort.
        let init = syscall!(client.composite_sign_init(1, Bytes::new()));
        assert_eq!(
            try_syscall!(client.composite_sign_init(1, Bytes::new())).unwrap_err(),
            Error::InvalidSerializedRequest
        );
        assert_eq!(
            try_syscall!(client.composite_sign_update(
                init.session_id.wrapping_add(1),
                0,
                Bytes::new()
            ))
            .unwrap_err(),
            Error::ObjectHandleInvalid
        );
        assert_eq!(
            try_syscall!(client.composite_sign_update(init.session_id, 1, Bytes::new()))
                .unwrap_err(),
            Error::InvalidSerializedRequest
        );

        syscall!(client.composite_abort());
        assert_eq!(
            try_syscall!(client.composite_sign_finish(init.session_id)).unwrap_err(),
            Error::ObjectHandleInvalid
        );

        // Populate slot 2 as well, then ResetAll wipes both.
        let gen2 = syscall!(client.composite_generate_key(2, 0));
        let _ = read_all_output(client, gen2.output_id, gen2.total_len);
        assert_eq!(syscall!(client.composite_backend_info()).occupied_bitmap, 0b0110);

        let reset = syscall!(client.composite_reset_all());
        assert_eq!(reset.deleted_slots, 2);
        assert_eq!(syscall!(client.composite_backend_info()).occupied_bitmap, 0);
        assert_eq!(
            try_syscall!(client.composite_get_public_key(1)).unwrap_err(),
            Error::NoSuchKey
        );
        assert_eq!(
            try_syscall!(client.composite_get_public_key(2)).unwrap_err(),
            Error::NoSuchKey
        );
    });
}

#[test]
fn corruption_orphan_seed_and_p384_fault_recovery() {
    with_client(|client, faults| {
        // 1. Orphan seed file (leftover from interrupted GenerateKey) does not mark slot occupied
        //    and gets cleaned/replaced when generating a fresh key in slot 0.
        let orphan_seed = Bytes::try_from([0x77u8; MLDSA87_SEED_LEN].as_slice()).unwrap();
        syscall!(client.write_file(
            Location::Internal,
            path!("comp_seed_0").into(),
            orphan_seed,
            None
        ));
        assert!(!syscall!(client.composite_slot_info(0)).info.occupied);
        assert_eq!(syscall!(client.composite_backend_info()).occupied_bitmap, 0);

        let gen = syscall!(client.composite_generate_key(0, 0));
        let pk_raw = read_all_output(client, gen.output_id, gen.total_len);
        let init = syscall!(client.composite_sign_init(0, Bytes::new()));
        syscall!(client.composite_sign_update(
            init.session_id,
            0,
            Bytes::try_from(b"after-orphan".as_slice()).unwrap()
        ));
        let fin = syscall!(client.composite_sign_finish(init.session_id));
        let sig = read_all_output(client, fin.output_id, fin.total_len);

        let mut hasher = StreamingSha512::new();
        hasher.update(b"after-orphan");
        let m_prime = hasher.finalize_m_prime(b"").unwrap();
        let mldsa_pk: &[u8; MLDSA87_PK_LEN] = pk_raw[..MLDSA87_PK_LEN].try_into().unwrap();
        let p384_pk: &[u8; P384_PK_SEC1_LEN] = pk_raw[MLDSA87_PK_LEN..].try_into().unwrap();
        let mldsa_sig: &[u8; MLDSA87_SIG_LEN] = sig[..MLDSA87_SIG_LEN].try_into().unwrap();
        let p384_sig: &[u8; 96] = sig[MLDSA87_SIG_LEN..].try_into().unwrap();
        assert!(mldsa87_verify_m_prime(mldsa_pk, &m_prime, mldsa_sig));
        assert!(p384_verify_m_prime(p384_pk, &m_prime, p384_sig));

        // 2. Corrupted pk_sha256 in comp_meta_0 triggers InternalError fail-closed on GetPublicKey.
        let mut meta =
            syscall!(client.read_file(Location::Internal, path!("comp_meta_0").into())).data;
        meta[30] ^= 0xFF;
        syscall!(client.write_file(Location::Internal, path!("comp_meta_0").into(), meta, None));
        assert_eq!(
            try_syscall!(client.composite_get_public_key(0)).unwrap_err(),
            Error::InternalError
        );

        // 3. Missing seed triggers NoSuchKey fail-closed even if metadata is present.
        syscall!(client.remove_file(Location::Internal, path!("comp_seed_0").into()));
        assert!(!syscall!(client.composite_slot_info(0)).info.occupied);
        assert_eq!(
            try_syscall!(client.composite_get_public_key(0)).unwrap_err(),
            Error::NoSuchKey
        );
        assert_eq!(
            try_syscall!(client.composite_sign_init(0, Bytes::new())).unwrap_err(),
            Error::NoSuchKey
        );
        syscall!(client.composite_delete_key(0));

        // 4. P-384 failure during GenerateKey rolls back cleanly without leaking metadata/seed/output.
        faults.fail_p384_generate.store(true, Ordering::SeqCst);
        assert_eq!(
            try_syscall!(client.composite_generate_key(3, 0)).unwrap_err(),
            Error::FunctionFailed
        );
        faults.fail_p384_generate.store(false, Ordering::SeqCst);

        faults.fail_p384_derive.store(true, Ordering::SeqCst);
        assert_eq!(
            try_syscall!(client.composite_generate_key(3, 0)).unwrap_err(),
            Error::FunctionFailed
        );
        faults.fail_p384_derive.store(false, Ordering::SeqCst);

        assert!(!syscall!(client.composite_slot_info(3)).info.occupied);
        assert!(
            try_syscall!(client.read_file(Location::Internal, path!("comp_seed_3").into()))
                .is_err()
        );
        assert!(
            try_syscall!(client.read_file(Location::Internal, path!("comp_meta_3").into()))
                .is_err()
        );

        // Subsequent clean generate in slot 3 succeeds, and P-384 sign failure surfaces cleanly.
        let gen3 = syscall!(client.composite_generate_key(3, 0));
        let _ = read_all_output(client, gen3.output_id, gen3.total_len);

        let init3 = syscall!(client.composite_sign_init(3, Bytes::new()));
        syscall!(client.composite_sign_update(
            init3.session_id,
            0,
            Bytes::try_from(b"msg".as_slice()).unwrap()
        ));
        faults.fail_p384_sign.store(true, Ordering::SeqCst);
        assert_eq!(
            try_syscall!(client.composite_sign_finish(init3.session_id)).unwrap_err(),
            Error::FunctionFailed
        );
        faults.fail_p384_sign.store(false, Ordering::SeqCst);
        // Sign counter must NOT advance when signing failed.
        assert_eq!(syscall!(client.composite_slot_info(3)).info.sign_counter, 0);
    });
}
