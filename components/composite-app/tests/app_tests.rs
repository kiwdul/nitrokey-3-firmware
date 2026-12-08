use core::sync::atomic::{AtomicU8, Ordering};
use std::{sync::Arc, time::Duration};

use apdu_app::App as ApduApp;
use composite_app::{
    ctaphid::CTAPHID_VENDOR_COMPSIG,
    protocol::{Opcode, ProtoError, COMPOSITE_AID_BYTES, PROTOCOL_VERSION, STATUS_OK},
    CompositeApp,
};
use composite_mldsa_p384::{
    composite_pk_sha256, composite_verify_raw,
    ssh::{encode_ssh_pubkey, encode_ssh_signature, verify_ssh_signature},
    MLDSA87_PK_LEN, MLDSA87_SIG_LEN, P384_PK_SEC1_LEN, RAW_COMPOSITE_PK_LEN,
    RAW_COMPOSITE_SIG_LEN,
};
use ctaphid_app::{App as CtaphidApp, Command};
use heapless::Vec as HVec;
use heapless_bytes::Bytes;
use iso7816::{App as IsoApp, Command as ApduCommand, Interface, Status};
use trussed::{
    backend::BackendId,
    platform::{Platform, UserInterface},
    serde_extensions::{ExtensionDispatch, ExtensionId, ExtensionImpl as _},
    service::ServiceResources,
    types::Context,
    virt::{self, StoreConfig, UptimeOffset},
};
use trussed_auth::{AuthExtension, MAX_PIN_LENGTH};
use trussed_auth_backend::{AuthBackend, AuthContext, FilesystemLayout};
use trussed_composite::{
    backend::{CompositeBackend, CompositeContext, CoreP384Provider},
    slot_flags, CompositeExtension, P384BackendKind,
};
use trussed_core::{
    api::{reply, request},
    serde_extensions::Extension as _,
    types::{consent::Level, Location},
    Error, InterruptFlag,
};

#[derive(Clone, Copy)]
enum TestBackendId {
    Composite,
    Auth,
}

#[derive(Clone, Copy)]
#[repr(u8)]
enum TestExtensionId {
    Auth = 0,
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
        match value {
            0 => Ok(Self::Auth),
            9 => Ok(Self::Composite),
            _ => Err(Error::RequestNotAvailable),
        }
    }
}

#[derive(Default)]
struct AppDispatchContext {
    auth: AuthContext,
    _composite: CompositeContext,
}

struct AppDispatch {
    auth: AuthBackend,
    composite: CompositeBackend,
}

impl Default for AppDispatch {
    fn default() -> Self {
        Self {
            auth: AuthBackend::new(Location::Internal, FilesystemLayout::V1),
            composite: CompositeBackend::new(),
        }
    }
}

impl ExtensionId<AuthExtension> for AppDispatch {
    type Id = TestExtensionId;
    const ID: Self::Id = TestExtensionId::Auth;
}

impl ExtensionId<CompositeExtension> for AppDispatch {
    type Id = TestExtensionId;
    const ID: Self::Id = TestExtensionId::Composite;
}

impl ExtensionDispatch for AppDispatch {
    type BackendId = TestBackendId;
    type Context = AppDispatchContext;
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
            (TestBackendId::Auth, TestExtensionId::Auth) => {
                self.auth
                    .extension_request_serialized(&mut ctx.core, &mut ctx.backends.auth, request, resources)
            }
            (TestBackendId::Composite, TestExtensionId::Composite) => {
                let req = CompositeExtension::deserialize_request(request)?;
                let rep = self.composite.handle_request(
                    &mut ctx.core,
                    &req,
                    resources,
                    &mut CoreP384Provider,
                )?;
                CompositeExtension::serialize_reply(&rep)
            }
            _ => Err(Error::RequestNotAvailable),
        }
    }
}

const TOUCH_APPROVE: u8 = 0;
const TOUCH_TIMEOUT: u8 = 1;

struct MockUi {
    mode: Arc<AtomicU8>,
    uptime_offset: UptimeOffset,
}

impl UserInterface for MockUi {
    fn check_user_presence(&mut self) -> Level {
        match self.mode.load(Ordering::SeqCst) {
            TOUCH_APPROVE => Level::Normal,
            TOUCH_TIMEOUT => {
                self.uptime_offset.add(Duration::from_secs(31));
                Level::None
            }
            _ => Level::None,
        }
    }
}

const BACKENDS: &[BackendId<TestBackendId>] = &[
    BackendId::Custom(TestBackendId::Composite),
    BackendId::Custom(TestBackendId::Auth),
    BackendId::Core,
];

fn with_app<F: FnOnce(CompositeApp<virt::Client<'_, AppDispatch>>, Arc<AtomicU8>)>(f: F) {
    let interrupt: &'static InterruptFlag = Box::leak(Box::new(InterruptFlag::new()));
    let mode = Arc::new(AtomicU8::new(TOUCH_APPROVE));
    let mode_ui = Arc::clone(&mode);

    virt::with_platform(StoreConfig::ram(), |mut platform| {
        let uptime_offset = platform.user_interface().uptime_offset();
        platform.user_interface().set_inner(Box::new(MockUi {
            mode: mode_ui,
            uptime_offset,
        }));
        platform.run_client_with_backends(
            "compsig",
            AppDispatch::default(),
            BACKENDS,
            |client| {
                let app = CompositeApp::new(client, Some(interrupt));
                f(app, mode);
            },
        );
    });
}

fn ctap_call(
    app: &mut CompositeApp<virt::Client<'_, AppDispatch>>,
    opcode: Opcode,
    payload: &[u8],
) -> Vec<u8> {
    let mut req = Vec::with_capacity(2 + payload.len());
    req.push(PROTOCOL_VERSION);
    req.push(opcode as u8);
    req.extend_from_slice(payload);
    let mut resp_buf = Bytes::<3072>::new();
    CtaphidApp::call(
        app,
        Command::Vendor(CTAPHID_VENDOR_COMPSIG),
        &req,
        resp_buf.as_mut_view(),
    )
    .expect("CTAPHID framing should succeed");
    resp_buf.to_vec()
}

fn ctap_ok(
    app: &mut CompositeApp<virt::Client<'_, AppDispatch>>,
    opcode: Opcode,
    payload: &[u8],
) -> Vec<u8> {
    let resp = ctap_call(app, opcode, payload);
    assert_eq!(resp[0], STATUS_OK, "unexpected error status {:?} for {:?}", resp[0], opcode);
    resp[1..].to_vec()
}

fn read_all_ctap(
    app: &mut CompositeApp<virt::Client<'_, AppDispatch>>,
    output_id: u32,
    total_len: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(usize::from(total_len));
    let mut offset = 0u16;
    loop {
        let mut payload = Vec::with_capacity(8);
        payload.extend_from_slice(&output_id.to_be_bytes());
        payload.extend_from_slice(&offset.to_be_bytes());
        payload.extend_from_slice(&2048u16.to_be_bytes());
        let data = ctap_ok(app, Opcode::ReadOutput, &payload);
        let remaining = u16::from_be_bytes([data[0], data[1]]);
        let chunk = &data[2..];
        out.extend_from_slice(chunk);
        offset = offset.checked_add(chunk.len() as u16).unwrap();
        if remaining == 0 {
            assert_eq!(offset, total_len);
            return out;
        }
    }
}

fn apdu_call(
    app: &mut CompositeApp<virt::Client<'_, AppDispatch>>,
    ins: u8,
    p1: u8,
    p2: u8,
    data: &[u8],
) -> Result<Vec<u8>, Status> {
    let mut raw = vec![0x00, ins, p1, p2];
    if !data.is_empty() {
        raw.push(0x00);
        raw.extend_from_slice(&(data.len() as u16).to_be_bytes());
        raw.extend_from_slice(data);
    }
    let cmd = ApduCommand::<3072>::try_from(raw.as_slice()).unwrap();
    let mut reply = HVec::<u8, 3072>::new();
    ApduApp::call(app, Interface::Contact, cmd.as_view(), reply.as_mut_view())?;
    Ok(reply.to_vec())
}

#[test]
fn ctaphid_full_flow_pin_touch_and_ssh_verify() {
    with_app(|mut app, mode| {
        assert!(app.has_interrupt());
        assert_eq!(CtaphidApp::commands(&app), &[Command::Vendor(CTAPHID_VENDOR_COMPSIG)]);

        // Invalid framing checks.
        let mut resp = Bytes::<3072>::new();
        CtaphidApp::call(&mut app, Command::Vendor(CTAPHID_VENDOR_COMPSIG), &[0x01], resp.as_mut_view()).unwrap();
        assert_eq!(resp[0], ProtoError::InvalidLen.code());

        resp.clear();
        CtaphidApp::call(&mut app, Command::Vendor(CTAPHID_VENDOR_COMPSIG), &[0x99, 0x01], resp.as_mut_view()).unwrap();
        assert_eq!(resp[0], ProtoError::InvalidVersion.code());

        resp.clear();
        CtaphidApp::call(&mut app, Command::Vendor(CTAPHID_VENDOR_COMPSIG), &[0x01, 0xFE], resp.as_mut_view()).unwrap();
        assert_eq!(resp[0], ProtoError::UnknownOpcode.code());

        let info = ctap_ok(&mut app, Opcode::GetInfo, &[]);
        assert_eq!(info[0], PROTOCOL_VERSION);
        assert_eq!(info[1], 4);
        assert_eq!(info[2], P384BackendKind::Software as u8);
        assert_eq!(info[3], 0);
        assert_eq!(info[4], 0); // no PIN set yet

        // Short PIN rejected; overly long PIN rejected.
        let err_short = ctap_call(&mut app, Opcode::PinSet, &[3, b'1', b'2', b'3']);
        assert_eq!(err_short[0], ProtoError::InvalidParam.code());
        let mut too_long = vec![(MAX_PIN_LENGTH + 1) as u8];
        too_long.extend(core::iter::repeat(b'a').take(MAX_PIN_LENGTH + 1));
        let err_long = ctap_call(&mut app, Opcode::PinSet, &too_long);
        assert_eq!(err_long[0], ProtoError::InvalidParam.code());

        // Set PIN (requires touch).
        let pin = b"123456";
        let mut pin_payload = vec![pin.len() as u8];
        pin_payload.extend_from_slice(pin);
        let retries = ctap_ok(&mut app, Opcode::PinSet, &pin_payload);
        assert_eq!(retries, &[8]);

        // Generate key in slot 0 with REQUIRE_TOUCH | REQUIRE_PIN | SSH_EMPTY_CTX_ONLY.
        let flags = slot_flags::REQUIRE_TOUCH | slot_flags::REQUIRE_PIN | slot_flags::SSH_EMPTY_CTX_ONLY;
        let gen = ctap_ok(&mut app, Opcode::GenerateKey, &[0, flags]);
        let output_id = u32::from_be_bytes(gen[0..4].try_into().unwrap());
        let total_len = u16::from_be_bytes(gen[4..6].try_into().unwrap());
        assert_eq!(total_len as usize, RAW_COMPOSITE_PK_LEN);
        let pk_sha_gen: [u8; 32] = gen[7..39].try_into().unwrap();
        let pk_raw = read_all_ctap(&mut app, output_id, total_len);
        let mldsa_pk: &[u8; MLDSA87_PK_LEN] = pk_raw[..MLDSA87_PK_LEN].try_into().unwrap();
        let p384_pk: &[u8; P384_PK_SEC1_LEN] = pk_raw[MLDSA87_PK_LEN..].try_into().unwrap();
        assert_eq!(pk_sha_gen, composite_pk_sha256(mldsa_pk, p384_pk));

        // Slot info matches.
        let sinfo = ctap_ok(&mut app, Opcode::GetSlotInfo, &[0]);
        assert_eq!(sinfo[0], 1);
        assert_eq!(sinfo[3], flags);

        // Non-empty context rejected for SSH_EMPTY_CTX_ONLY slot.
        let mut bad_init = vec![0u8, 3];
        bad_init.extend_from_slice(b"abc");
        assert_eq!(ctap_call(&mut app, Opcode::SignInit, &bad_init)[0], ProtoError::InvalidParam.code());

        // Sign a 10 KiB message over multiple 2048 B CTAPHID chunks.
        let msg = vec![0x5Cu8; 10 * 1024];
        let sinit = ctap_ok(&mut app, Opcode::SignInit, &[0, 0]);
        let session_id = u32::from_be_bytes(sinit[0..4].try_into().unwrap());

        // Concurrent SignInit rejected without breaking active session.
        assert_eq!(ctap_call(&mut app, Opcode::SignInit, &[0, 0])[0], ProtoError::BusySession.code());

        for (seq, chunk) in msg.chunks(2048).enumerate() {
            let mut up = Vec::with_capacity(8 + chunk.len());
            up.extend_from_slice(&session_id.to_be_bytes());
            up.extend_from_slice(&(seq as u32).to_be_bytes());
            up.extend_from_slice(chunk);
            let urep = ctap_ok(&mut app, Opcode::SignUpdate, &up);
            let total_rx = u32::from_be_bytes(urep[0..4].try_into().unwrap());
            assert_eq!(total_rx as usize, (seq + 1) * 2048);
        }

        let sfin = ctap_ok(&mut app, Opcode::SignFinish, &session_id.to_be_bytes());
        let sig_id = u32::from_be_bytes(sfin[0..4].try_into().unwrap());
        let sig_len = u16::from_be_bytes(sfin[4..6].try_into().unwrap());
        let counter = u32::from_be_bytes(sfin[6..10].try_into().unwrap());
        assert_eq!(sig_len as usize, RAW_COMPOSITE_SIG_LEN);
        assert_eq!(counter, 1);

        let sig_raw = read_all_ctap(&mut app, sig_id, sig_len);
        assert!(composite_verify_raw(
            mldsa_pk,
            p384_pk,
            &msg,
            b"",
            sig_raw.as_slice().try_into().unwrap()
        ));

        let ssh_pk = encode_ssh_pubkey(mldsa_pk, p384_pk).unwrap();
        let ssh_sig = encode_ssh_signature(
            sig_raw[..MLDSA87_SIG_LEN].try_into().unwrap(),
            sig_raw[MLDSA87_SIG_LEN..].try_into().unwrap(),
        )
        .unwrap();
        assert!(verify_ssh_signature(&ssh_pk, &msg, &ssh_sig));

        // Touch timeout cleans up backend session and allows retry.
        let sinit_to = ctap_ok(&mut app, Opcode::SignInit, &[0, 0]);
        let sid_to = u32::from_be_bytes(sinit_to[0..4].try_into().unwrap());
        mode.store(TOUCH_TIMEOUT, Ordering::SeqCst);
        let to_err = ctap_call(&mut app, Opcode::SignFinish, &sid_to.to_be_bytes());
        assert_eq!(to_err[0], ProtoError::TouchTimeout.code());
        mode.store(TOUCH_APPROVE, Ordering::SeqCst);

        // Next clean session still succeeds after aborted/denied touches.
        let sinit_ok = ctap_ok(&mut app, Opcode::SignInit, &[0, 0]);
        let sid_ok = u32::from_be_bytes(sinit_ok[0..4].try_into().unwrap());
        let sfin_ok = ctap_ok(&mut app, Opcode::SignFinish, &sid_ok.to_be_bytes());
        let sig_ok_id = u32::from_be_bytes(sfin_ok[0..4].try_into().unwrap());
        let sig_ok_len = u16::from_be_bytes(sfin_ok[4..6].try_into().unwrap());
        let _ = read_all_ctap(&mut app, sig_ok_id, sig_ok_len);

        // Change PIN, verify new PIN, verify lockout & recovery via ResetAll.
        let new_pin = b"abcdef";
        let mut chg = vec![pin.len() as u8];
        chg.extend_from_slice(pin);
        chg.push(new_pin.len() as u8);
        chg.extend_from_slice(new_pin);
        assert_eq!(ctap_ok(&mut app, Opcode::PinChange, &chg), &[8]);

        // Exhaust retries with wrong PIN.
        let mut bad_pin = vec![6];
        bad_pin.extend_from_slice(b"xxxxxx");
        for expected_rem in (1..8).rev() {
            let r = ctap_call(&mut app, Opcode::PinVerify, &bad_pin);
            assert_eq!(r, &[ProtoError::PinInvalid.code(), expected_rem]);
        }
        let blocked = ctap_call(&mut app, Opcode::PinVerify, &bad_pin);
        assert_eq!(blocked, &[ProtoError::PinBlocked.code(), 0]);

        // Cannot sign when PIN is blocked/unverified.
        assert_eq!(ctap_call(&mut app, Opcode::SignInit, &[0, 0])[0], ProtoError::PinRequired.code());

        // ResetAll with touch recovers device and clears keys and PIN.
        let rst = ctap_ok(&mut app, Opcode::ResetAll, &[]);
        assert_eq!(rst, &[1]);
        let info_after = ctap_ok(&mut app, Opcode::GetInfo, &[]);
        assert_eq!(info_after[3], 0);
        assert_eq!(info_after[4], 0);
    });
}

#[test]
fn apdu_select_pin_deselect_and_signing() {
    with_app(|mut app, _mode| {
        assert_eq!(IsoApp::aid(&app).as_bytes(), &COMPOSITE_AID_BYTES);

        // SELECT returns GET_INFO payload.
        let select_bytes = [
            0x00, 0xA4, 0x04, 0x00, COMPOSITE_AID_BYTES.len() as u8,
            COMPOSITE_AID_BYTES[0], COMPOSITE_AID_BYTES[1], COMPOSITE_AID_BYTES[2],
            COMPOSITE_AID_BYTES[3], COMPOSITE_AID_BYTES[4], COMPOSITE_AID_BYTES[5],
            COMPOSITE_AID_BYTES[6], COMPOSITE_AID_BYTES[7], COMPOSITE_AID_BYTES[8],
        ];
        let select_cmd = ApduCommand::<3072>::try_from(select_bytes.as_slice()).unwrap();
        let mut select_reply = HVec::<u8, 3072>::new();
        ApduApp::select(
            &mut app,
            Interface::Contact,
            select_cmd.as_view(),
            select_reply.as_mut_view(),
        )
        .expect("SELECT must succeed");
        assert_eq!(select_reply[0], PROTOCOL_VERSION);
        assert_eq!(select_reply[1], 4);

        // Invalid P1/INS checks.
        assert_eq!(
            apdu_call(&mut app, Opcode::GetInfo as u8, 0x02, 0x00, &[]).unwrap_err(),
            Status::IncorrectP1OrP2Parameter
        );
        assert_eq!(
            apdu_call(&mut app, 0xEE, PROTOCOL_VERSION, 0x00, &[]).unwrap_err(),
            Status::InstructionNotSupportedOrInvalid
        );

        // Set PIN & generate key over APDU.
        let pin = b"654321";
        let mut pset = vec![pin.len() as u8];
        pset.extend_from_slice(pin);
        assert_eq!(
            apdu_call(&mut app, Opcode::PinSet as u8, PROTOCOL_VERSION, 0x00, &pset).unwrap(),
            vec![8]
        );
        let gen = apdu_call(
            &mut app,
            Opcode::GenerateKey as u8,
            PROTOCOL_VERSION,
            0x00,
            &[2, slot_flags::REQUIRE_PIN],
        )
        .unwrap();
        let pk_id = u32::from_be_bytes(gen[0..4].try_into().unwrap());
        let _pk_len = u16::from_be_bytes(gen[4..6].try_into().unwrap());
        let mut ro_req = Vec::new();
        ro_req.extend_from_slice(&pk_id.to_be_bytes());
        ro_req.extend_from_slice(&0u16.to_be_bytes());
        ro_req.extend_from_slice(&2048u16.to_be_bytes());
        let pk_c1 = apdu_call(&mut app, Opcode::ReadOutput as u8, PROTOCOL_VERSION, 0x00, &ro_req).unwrap();
        assert_ne!(u16::from_be_bytes([pk_c1[0], pk_c1[1]]), 0);

        // Start a signing session, then deselect -> aborts session AND clears PIN verification!
        let _sinit = apdu_call(
            &mut app,
            Opcode::SignInit as u8,
            PROTOCOL_VERSION,
            0x00,
            &[2, 0],
        )
        .unwrap();
        ApduApp::deselect(&mut app);

        // Subsequent SignInit fails with SecurityStatusNotSatisfied because PIN was cleared.
        assert_eq!(
            apdu_call(&mut app, Opcode::SignInit as u8, PROTOCOL_VERSION, 0x00, &[2, 0]).unwrap_err(),
            Status::SecurityStatusNotSatisfied
        );

        // Wrong PIN over APDU reports RemainingRetries(7).
        let bad = vec![6, b'0', b'0', b'0', b'0', b'0', b'0'];
        assert_eq!(
            apdu_call(&mut app, Opcode::PinVerify as u8, PROTOCOL_VERSION, 0x00, &bad).unwrap_err(),
            Status::RemainingRetries(7)
        );

        // Correct PIN unlocks signing, and Abort works cleanly now that session wasn't left dangling.
        assert_eq!(
            apdu_call(&mut app, Opcode::PinVerify as u8, PROTOCOL_VERSION, 0x00, &pset).unwrap(),
            vec![8]
        );
        let sinit2 = apdu_call(&mut app, Opcode::SignInit as u8, PROTOCOL_VERSION, 0x00, &[2, 0]).unwrap();
        let sfin2 = apdu_call(&mut app, Opcode::SignFinish as u8, PROTOCOL_VERSION, 0x00, &sinit2).unwrap();
        assert_eq!(u16::from_be_bytes(sfin2[4..6].try_into().unwrap()) as usize, RAW_COMPOSITE_SIG_LEN);
    });
}
