#![no_std]
#![warn(trivial_casts, unused, unused_qualifications)]

//! Experimental Nitrokey 3 device application for composite ML-DSA-87 + ECDSA P-384 signatures.
//!
//! This application intentionally uses an explicit experimental vendor command
//! (`CTAPHID 0x73`) and dedicated ISO 7816 AID (`A000000847 02000001`) rather than
//! misrepresenting standard FIDO2, PIV, or OpenPGP support for an algorithm not
//! defined by those protocols.
//!
//! It is transport- and protocol-agnostic with respect to SSH: it signs arbitrary
//! messages with explicit RFC 10073 context `ctx` and returns raw composite keys
//! and signatures. Host tooling formats SSH wire blobs (`ssh-mldsa87-p384`).

pub mod apdu;
pub mod ctaphid;
pub mod protocol;

use trussed_auth::{AuthClient, Pin, PinId};
use trussed_composite::{slot_flags, CompositeClient, MAX_CHUNK_LEN, MAX_CTX_LEN, MAX_SLOTS};
use trussed_core::{
    try_syscall,
    types::{consent, Bytes},
    Error as TrussedError, InterruptFlag, UiClient,
};
use zeroize::Zeroize as _;

use protocol::{
    Opcode, OutBuf, ProtoError, DEFAULT_PIN_RETRIES, MAX_HOST_CHUNK_LEN, MAX_PIN_LEN, MIN_PIN_LEN,
    PROTOCOL_VERSION, TOUCH_TIMEOUT_MS,
};

#[derive(Debug, Clone, Copy)]
#[repr(u8)]
enum AppPin {
    User = 0,
}

impl From<AppPin> for PinId {
    fn from(value: AppPin) -> Self {
        (value as u8).into()
    }
}

#[derive(Debug, Clone, Copy)]
struct ActiveSession {
    session_id: u32,
    slot_flags: u8,
    next_host_seq: u32,
    next_backend_seq: u32,
}

pub struct App<C> {
    client: C,
    interrupt: Option<&'static InterruptFlag>,
    pin_verified: bool,
    active_session: Option<ActiveSession>,
}

pub type CompositeApp<C> = App<C>;

impl<C> App<C>
where
    C: CompositeClient + AuthClient + UiClient,
{
    pub fn new(client: C, interrupt: Option<&'static InterruptFlag>) -> Self {
        Self {
            client,
            interrupt,
            pin_verified: false,
            active_session: None,
        }
    }

    pub fn has_interrupt(&self) -> bool {
        self.interrupt.is_some()
    }

    pub(crate) fn on_deselect(&mut self) {
        self.pin_verified = false;
        self.active_session = None;
        let _ = try_syscall!(self.client.composite_abort());
    }

    fn has_user_pin(&mut self) -> Result<bool, ProtoError> {
        let rep = try_syscall!(self.client.has_pin(AppPin::User))
            .map_err(|_| ProtoError::InternalError)?;
        Ok(rep.has_pin)
    }

    pub(crate) fn current_pin_retries(&mut self) -> u8 {
        match try_syscall!(self.client.pin_retries(AppPin::User)) {
            Ok(rep) => rep.retries.unwrap_or(DEFAULT_PIN_RETRIES),
            Err(_) => 0,
        }
    }

    fn require_user_presence(&mut self) -> Result<(), ProtoError> {
        let rep = try_syscall!(self.client.confirm_user_present(TOUCH_TIMEOUT_MS))
            .map_err(|_| ProtoError::TouchDenied)?;
        match rep.result {
            Ok(()) => Ok(()),
            Err(consent::Error::TimedOut) => Err(ProtoError::TouchTimeout),
            Err(_) => Err(ProtoError::TouchDenied),
        }
    }

    fn copy_pin(slice: &[u8]) -> Result<Pin, ProtoError> {
        Bytes::try_from(slice).map_err(|_| ProtoError::InvalidParam)
    }

    fn wipe_pin(pin: &mut Pin) {
        pin.as_mut_slice().zeroize();
        pin.clear();
    }

    fn parse_pin_slice(data: &[u8]) -> Result<(&[u8], &[u8]), ProtoError> {
        if data.is_empty() {
            return Err(ProtoError::InvalidLen);
        }
        let len = usize::from(data[0]);
        if data.len() < 1 + len {
            return Err(ProtoError::InvalidLen);
        }
        Ok((&data[1..1 + len], &data[1 + len..]))
    }

    fn check_pin_internal(&mut self, slice: &[u8]) -> Result<u8, ProtoError> {
        if !self.has_user_pin()? {
            return Err(ProtoError::InvalidParam);
        }
        let retries_before = self.current_pin_retries();
        if retries_before == 0 {
            self.pin_verified = false;
            return Err(ProtoError::PinBlocked);
        }
        let mut pin = Self::copy_pin(slice)?;
        let res = try_syscall!(self.client.check_pin(AppPin::User, pin.clone()));
        Self::wipe_pin(&mut pin);
        let rep = res.map_err(|_| ProtoError::InternalError)?;
        if rep.success {
            self.pin_verified = true;
            Ok(self.current_pin_retries())
        } else {
            self.pin_verified = false;
            if self.current_pin_retries() == 0 {
                Err(ProtoError::PinBlocked)
            } else {
                Err(ProtoError::PinInvalid)
            }
        }
    }

    fn map_backend_err(err: TrussedError) -> ProtoError {
        match err {
            TrussedError::NoSuchKey => ProtoError::SlotEmpty,
            TrussedError::WrongKeyKind => ProtoError::SlotOccupied,
            TrussedError::MechanismParamInvalid => ProtoError::InvalidParam,
            TrussedError::InvalidSerializedRequest => ProtoError::BusySession,
            TrussedError::ObjectHandleInvalid => ProtoError::InvalidSession,
            TrussedError::RequestNotAvailable | TrussedError::MechanismNotAvailable => {
                ProtoError::NotSupported
            }
            _ => ProtoError::InternalError,
        }
    }

    pub(crate) fn write_info<O: OutBuf + ?Sized>(
        &mut self,
        out: &mut O,
    ) -> Result<(), ProtoError> {
        let info = try_syscall!(self.client.composite_backend_info())
            .map_err(Self::map_backend_err)?;
        let pin_configured = self.has_user_pin()?;
        let retries = if pin_configured {
            self.current_pin_retries()
        } else {
            0
        };
        out.push_byte(PROTOCOL_VERSION)?;
        out.push_byte(info.max_slots)?;
        out.push_byte(info.p384_backend as u8)?;
        out.push_byte(info.occupied_bitmap)?;
        out.push_byte(u8::from(pin_configured))?;
        out.push_byte(retries)?;
        out.push_byte(u8::from(self.pin_verified))?;
        out.extend_bytes(&(MAX_HOST_CHUNK_LEN as u16).to_be_bytes())?;
        out.push_byte(MAX_CTX_LEN as u8)?;
        Ok(())
    }

    pub(crate) fn dispatch_opcode<O: OutBuf + ?Sized>(
        &mut self,
        opcode: Opcode,
        payload: &[u8],
        out: &mut O,
    ) -> Result<(), ProtoError> {
        match opcode {
            Opcode::GetInfo => {
                if !payload.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                self.write_info(out)
            }
            Opcode::GetSlotInfo => {
                if payload.len() != 1 {
                    return Err(ProtoError::InvalidLen);
                }
                let slot = payload[0];
                if slot >= MAX_SLOTS {
                    return Err(ProtoError::InvalidParam);
                }
                let rep = try_syscall!(self.client.composite_slot_info(slot))
                    .map_err(Self::map_backend_err)?;
                out.push_byte(u8::from(rep.info.occupied))?;
                out.push_byte(rep.info.alg)?;
                out.push_byte(rep.info.p384_backend as u8)?;
                out.push_byte(rep.info.flags)?;
                out.extend_bytes(&rep.info.sign_counter.to_be_bytes())?;
                out.extend_bytes(&rep.info.pk_sha256)?;
                Ok(())
            }
            Opcode::GenerateKey => {
                if payload.len() != 2 {
                    return Err(ProtoError::InvalidLen);
                }
                let slot = payload[0];
                let flags = payload[1];
                if slot >= MAX_SLOTS || (flags & !0x07) != 0 {
                    return Err(ProtoError::InvalidParam);
                }
                let pin_configured = self.has_user_pin()?;
                if pin_configured && !self.pin_verified {
                    return Err(ProtoError::PinRequired);
                }
                if (flags & slot_flags::REQUIRE_PIN) != 0 && !pin_configured {
                    return Err(ProtoError::PinRequired);
                }
                let existing = try_syscall!(self.client.composite_slot_info(slot))
                    .map_err(Self::map_backend_err)?;
                if existing.info.occupied {
                    return Err(ProtoError::SlotOccupied);
                }
                self.require_user_presence()?;
                let rep = try_syscall!(self.client.composite_generate_key(slot, flags))
                    .map_err(Self::map_backend_err)?;
                out.extend_bytes(&rep.output_id.to_be_bytes())?;
                out.extend_bytes(&rep.total_len.to_be_bytes())?;
                out.push_byte(rep.p384_backend as u8)?;
                out.extend_bytes(&rep.pk_sha256)?;
                Ok(())
            }
            Opcode::GetPublicKey => {
                if payload.len() != 1 {
                    return Err(ProtoError::InvalidLen);
                }
                let slot = payload[0];
                if slot >= MAX_SLOTS {
                    return Err(ProtoError::InvalidParam);
                }
                let rep = try_syscall!(self.client.composite_get_public_key(slot))
                    .map_err(Self::map_backend_err)?;
                out.extend_bytes(&rep.output_id.to_be_bytes())?;
                out.extend_bytes(&rep.total_len.to_be_bytes())?;
                out.push_byte(rep.flags)?;
                out.push_byte(rep.p384_backend as u8)?;
                out.extend_bytes(&rep.sign_counter.to_be_bytes())?;
                out.extend_bytes(&rep.pk_sha256)?;
                Ok(())
            }
            Opcode::SignInit => {
                if payload.len() < 2 {
                    return Err(ProtoError::InvalidLen);
                }
                if self.active_session.is_some() {
                    return Err(ProtoError::BusySession);
                }
                let slot = payload[0];
                let ctx_len = usize::from(payload[1]);
                if slot >= MAX_SLOTS || payload.len() != 2 + ctx_len || ctx_len > MAX_CTX_LEN {
                    return Err(ProtoError::InvalidParam);
                }
                let slot_info = try_syscall!(self.client.composite_slot_info(slot))
                    .map_err(Self::map_backend_err)?
                    .info;
                if !slot_info.occupied {
                    return Err(ProtoError::SlotEmpty);
                }
                if (slot_info.flags & slot_flags::SSH_EMPTY_CTX_ONLY) != 0 && ctx_len != 0 {
                    return Err(ProtoError::InvalidParam);
                }
                let pin_configured = self.has_user_pin()?;
                if (pin_configured || (slot_info.flags & slot_flags::REQUIRE_PIN) != 0)
                    && !(pin_configured && self.pin_verified)
                {
                    return Err(ProtoError::PinRequired);
                }
                let ctx = Bytes::try_from(&payload[2..]).map_err(|_| ProtoError::InvalidParam)?;
                let rep = try_syscall!(self.client.composite_sign_init(slot, ctx))
                    .map_err(Self::map_backend_err)?;
                self.active_session = Some(ActiveSession {
                    session_id: rep.session_id,
                    slot_flags: slot_info.flags,
                    next_host_seq: 0,
                    next_backend_seq: 0,
                });
                out.extend_bytes(&rep.session_id.to_be_bytes())?;
                Ok(())
            }
            Opcode::SignUpdate => {
                if payload.len() < 8 {
                    return Err(ProtoError::InvalidLen);
                }
                let session_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                let seq = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                let data = &payload[8..];
                if data.len() > MAX_HOST_CHUNK_LEN {
                    return Err(ProtoError::InvalidLen);
                }
                let mut session = match self.active_session {
                    Some(s) if s.session_id == session_id => s,
                    _ => return Err(ProtoError::InvalidSession),
                };
                if seq != session.next_host_seq {
                    return Err(ProtoError::InvalidParam);
                }
                let mut total_bytes = 0u32;
                if data.is_empty() {
                    let rep = try_syscall!(self.client.composite_sign_update(
                        session_id,
                        session.next_backend_seq,
                        Bytes::new(),
                    ))
                    .map_err(|e| {
                        self.active_session = None;
                        let _ = try_syscall!(self.client.composite_abort());
                        Self::map_backend_err(e)
                    })?;
                    session.next_backend_seq = session.next_backend_seq.wrapping_add(1);
                    total_bytes = rep.total_bytes;
                } else {
                    for slice in data.chunks(MAX_CHUNK_LEN) {
                        let chunk =
                            Bytes::try_from(slice).map_err(|_| ProtoError::InvalidParam)?;
                        let rep = try_syscall!(self.client.composite_sign_update(
                            session_id,
                            session.next_backend_seq,
                            chunk,
                        ))
                        .map_err(|e| {
                            self.active_session = None;
                            let _ = try_syscall!(self.client.composite_abort());
                            Self::map_backend_err(e)
                        })?;
                        session.next_backend_seq = session.next_backend_seq.wrapping_add(1);
                        total_bytes = rep.total_bytes;
                    }
                }
                session.next_host_seq = session.next_host_seq.wrapping_add(1);
                self.active_session = Some(session);
                out.extend_bytes(&total_bytes.to_be_bytes())?;
                Ok(())
            }
            Opcode::SignFinish => {
                if payload.len() != 4 {
                    return Err(ProtoError::InvalidLen);
                }
                let session_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                let session = match self.active_session {
                    Some(s) if s.session_id == session_id => {
                        self.active_session = None;
                        s
                    }
                    _ => return Err(ProtoError::InvalidSession),
                };
                if (session.slot_flags & slot_flags::REQUIRE_TOUCH) != 0 {
                    if let Err(err) = self.require_user_presence() {
                        let _ = try_syscall!(self.client.composite_abort());
                        return Err(err);
                    }
                }
                let rep = try_syscall!(self.client.composite_sign_finish(session.session_id))
                    .map_err(Self::map_backend_err)?;
                out.extend_bytes(&rep.output_id.to_be_bytes())?;
                out.extend_bytes(&rep.total_len.to_be_bytes())?;
                out.extend_bytes(&rep.sign_counter.to_be_bytes())?;
                Ok(())
            }
            Opcode::ReadOutput => {
                if payload.len() != 8 {
                    return Err(ProtoError::InvalidLen);
                }
                let output_id = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                let mut offset = u16::from_be_bytes(payload[4..6].try_into().unwrap());
                let req_max = usize::from(u16::from_be_bytes(payload[6..8].try_into().unwrap()));
                let header_idx = out.cur_len();
                let avail_payload = out.cap().saturating_sub(header_idx + 2);
                let target_len = req_max.min(MAX_HOST_CHUNK_LEN).min(avail_payload);
                if target_len == 0 {
                    return Err(ProtoError::InvalidParam);
                }
                // Reserve 2 bytes for remaining_u16.
                out.extend_bytes(&[0u8, 0u8])?;

                let mut collected = 0usize;
                let mut last_remaining = 0u16;
                while collected < target_len {
                    let step = (target_len - collected).min(MAX_CHUNK_LEN) as u16;
                    let rep = try_syscall!(self.client.composite_read_output(
                        output_id,
                        offset,
                        step,
                    ))
                    .map_err(Self::map_backend_err)?;
                    let chunk_len = rep.data.len();
                    if chunk_len == 0 {
                        return Err(ProtoError::InternalError);
                    }
                    out.extend_bytes(&rep.data)?;
                    collected += chunk_len;
                    offset = offset.checked_add(chunk_len as u16).ok_or(ProtoError::InvalidParam)?;
                    last_remaining = rep.remaining;
                    if last_remaining == 0 {
                        break;
                    }
                }
                let rem_be = last_remaining.to_be_bytes();
                out.set_byte(header_idx, rem_be[0]);
                out.set_byte(header_idx + 1, rem_be[1]);
                Ok(())
            }
            Opcode::DeleteKey => {
                if payload.len() != 1 {
                    return Err(ProtoError::InvalidLen);
                }
                let slot = payload[0];
                if slot >= MAX_SLOTS {
                    return Err(ProtoError::InvalidParam);
                }
                if self.has_user_pin()? && !self.pin_verified {
                    return Err(ProtoError::PinRequired);
                }
                self.require_user_presence()?;
                self.active_session = None;
                let _ = try_syscall!(self.client.composite_abort());
                let rep = try_syscall!(self.client.composite_delete_key(slot))
                    .map_err(Self::map_backend_err)?;
                out.push_byte(u8::from(rep.deleted))?;
                Ok(())
            }
            Opcode::Abort => {
                if !payload.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                self.active_session = None;
                try_syscall!(self.client.composite_abort()).map_err(Self::map_backend_err)?;
                Ok(())
            }
            Opcode::PinSet => {
                let (pin_slice, rest) = Self::parse_pin_slice(payload)?;
                if !rest.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                if pin_slice.len() < MIN_PIN_LEN || pin_slice.len() > MAX_PIN_LEN {
                    return Err(ProtoError::InvalidParam);
                }
                if self.has_user_pin()? {
                    return Err(ProtoError::SlotOccupied);
                }
                self.require_user_presence()?;
                let mut pin = Self::copy_pin(pin_slice)?;
                let res = try_syscall!(self.client.set_pin(
                    AppPin::User,
                    pin.clone(),
                    Some(DEFAULT_PIN_RETRIES),
                    false,
                ));
                Self::wipe_pin(&mut pin);
                res.map_err(|_| ProtoError::InternalError)?;
                self.pin_verified = true;
                out.push_byte(DEFAULT_PIN_RETRIES)?;
                Ok(())
            }
            Opcode::PinVerify => {
                let (pin_slice, rest) = Self::parse_pin_slice(payload)?;
                if !rest.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                let retries = self.check_pin_internal(pin_slice)?;
                out.push_byte(retries)?;
                Ok(())
            }
            Opcode::PinChange => {
                let (old_slice, rest) = Self::parse_pin_slice(payload)?;
                let (new_slice, tail) = Self::parse_pin_slice(rest)?;
                if !tail.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                if !self.has_user_pin()? {
                    return Err(ProtoError::InvalidParam);
                }
                if self.current_pin_retries() == 0 {
                    self.pin_verified = false;
                    return Err(ProtoError::PinBlocked);
                }
                if new_slice.len() < MIN_PIN_LEN || new_slice.len() > MAX_PIN_LEN {
                    return Err(ProtoError::InvalidParam);
                }
                let mut old_pin = Self::copy_pin(old_slice)?;
                let mut new_pin = match Self::copy_pin(new_slice) {
                    Ok(p) => p,
                    Err(e) => {
                        Self::wipe_pin(&mut old_pin);
                        return Err(e);
                    }
                };
                let res = try_syscall!(self.client.change_pin(
                    AppPin::User,
                    old_pin.clone(),
                    new_pin.clone(),
                ));
                Self::wipe_pin(&mut old_pin);
                Self::wipe_pin(&mut new_pin);
                let rep = res.map_err(|_| ProtoError::InternalError)?;
                if rep.success {
                    self.pin_verified = true;
                    out.push_byte(self.current_pin_retries())?;
                    Ok(())
                } else {
                    self.pin_verified = false;
                    if self.current_pin_retries() == 0 {
                        Err(ProtoError::PinBlocked)
                    } else {
                        Err(ProtoError::PinInvalid)
                    }
                }
            }
            Opcode::PinDelete => {
                let (pin_slice, rest) = Self::parse_pin_slice(payload)?;
                if !rest.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                let _ = self.check_pin_internal(pin_slice)?;
                self.require_user_presence()?;
                try_syscall!(self.client.delete_pin(AppPin::User))
                    .map_err(|_| ProtoError::InternalError)?;
                self.pin_verified = false;
                Ok(())
            }
            Opcode::ResetAll => {
                if !payload.is_empty() {
                    return Err(ProtoError::InvalidLen);
                }
                self.require_user_presence()?;
                self.active_session = None;
                self.pin_verified = false;
                let rep = try_syscall!(self.client.composite_reset_all())
                    .map_err(Self::map_backend_err)?;
                try_syscall!(self.client.delete_all_pins())
                    .map_err(|_| ProtoError::InternalError)?;
                out.push_byte(rep.deleted_slots)?;
                Ok(())
            }
        }
    }
}
