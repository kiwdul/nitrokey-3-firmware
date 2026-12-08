use std::fmt;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use composite_app::protocol::{Opcode, ProtoError, PROTOCOL_VERSION, STATUS_OK};
use composite_mldsa_p384::{
    ssh::{encode_ssh_pubkey, encode_ssh_signature, SSH_KEY_TYPE},
    MLDSA87_PK_LEN, MLDSA87_SIG_LEN, P384_PK_SEC1_LEN, P384_SIG_RAW_LEN, RAW_COMPOSITE_PK_LEN,
    RAW_COMPOSITE_SIG_LEN,
};
use trussed_composite::P384BackendKind;

#[derive(Debug)]
pub enum AgentError {
    Transport(String),
    Device(ProtoError, Option<u8>),
    MalformedReply(&'static str),
    Crypto(composite_mldsa_p384::Error),
    Io(std::io::Error),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
            Self::Device(err, Some(retries)) => {
                write!(f, "device error: {err:?} (remaining PIN retries: {retries})")
            }
            Self::Device(err, None) => write!(f, "device error: {err:?}"),
            Self::MalformedReply(msg) => write!(f, "malformed device reply: {msg}"),
            Self::Crypto(err) => write!(f, "composite crypto error: {err:?}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<composite_mldsa_p384::Error> for AgentError {
    fn from(err: composite_mldsa_p384::Error) -> Self {
        Self::Crypto(err)
    }
}

impl From<std::io::Error> for AgentError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

fn proto_err_from_code(code: u8) -> ProtoError {
    match code {
        0x01 => ProtoError::InvalidLen,
        0x02 => ProtoError::InvalidVersion,
        0x03 => ProtoError::UnknownOpcode,
        0x04 => ProtoError::InvalidParam,
        0x05 => ProtoError::SlotEmpty,
        0x06 => ProtoError::SlotOccupied,
        0x07 => ProtoError::PinRequired,
        0x08 => ProtoError::PinInvalid,
        0x09 => ProtoError::PinBlocked,
        0x0A => ProtoError::TouchDenied,
        0x0B => ProtoError::TouchTimeout,
        0x0C => ProtoError::BusySession,
        0x0D => ProtoError::InvalidSession,
        0x0E => ProtoError::InternalError,
        _ => ProtoError::NotSupported,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceInfo {
    pub protocol_version: u8,
    pub max_slots: u8,
    pub p384_backend: P384BackendKind,
    pub occupied_bitmap: u8,
    pub pin_configured: bool,
    pub pin_retries: u8,
    pub pin_verified: bool,
    pub max_chunk: u16,
    pub max_ctx: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SlotInfoReply {
    pub occupied: bool,
    pub alg: u8,
    pub p384_backend: P384BackendKind,
    pub flags: u8,
    pub sign_counter: u32,
    pub pk_sha256: [u8; 32],
}

#[derive(Debug, Clone)]
pub struct GeneratedKey {
    pub raw_pk: [u8; RAW_COMPOSITE_PK_LEN],
    pub pk_sha256: [u8; 32],
    pub p384_backend: P384BackendKind,
}

impl GeneratedKey {
    pub fn ssh_pubkey_blob(&self) -> Result<Vec<u8>, AgentError> {
        let mldsa_pk: &[u8; MLDSA87_PK_LEN] = &self.raw_pk[..MLDSA87_PK_LEN].try_into().unwrap();
        let p384_pk: &[u8; P384_PK_SEC1_LEN] =
            &self.raw_pk[MLDSA87_PK_LEN..].try_into().unwrap();
        Ok(encode_ssh_pubkey(mldsa_pk, p384_pk)?)
    }

    pub fn authorized_keys_line(&self, comment: &str) -> Result<String, AgentError> {
        let blob = self.ssh_pubkey_blob()?;
        Ok(format_authorized_keys_line(&blob, comment))
    }
}

pub fn format_authorized_keys_line(ssh_pubkey_blob: &[u8], comment: &str) -> String {
    let b64 = BASE64.encode(ssh_pubkey_blob);
    if comment.is_empty() {
        format!("{SSH_KEY_TYPE} {b64}")
    } else {
        format!("{SSH_KEY_TYPE} {b64} {comment}")
    }
}

pub fn encode_raw_sig_to_ssh(raw_sig: &[u8; RAW_COMPOSITE_SIG_LEN]) -> Result<Vec<u8>, AgentError> {
    let mldsa_sig: &[u8; MLDSA87_SIG_LEN] = &raw_sig[..MLDSA87_SIG_LEN].try_into().unwrap();
    let p384_sig: &[u8; P384_SIG_RAW_LEN] = &raw_sig[MLDSA87_SIG_LEN..].try_into().unwrap();
    Ok(encode_ssh_signature(mldsa_sig, p384_sig)?)
}

pub trait CompsigTransport {
    /// Sends `[PROTOCOL_VERSION, opcode, payload...]` over CTAPHID `0x73` (or sim)
    /// and returns `[status, payload...]`.
    fn exchange(&mut self, request: &[u8]) -> Result<Vec<u8>, AgentError>;
}

pub struct CompsigDevice<T: CompsigTransport> {
    transport: T,
}

impl<T: CompsigTransport> CompsigDevice<T> {
    pub fn new(transport: T) -> Self {
        Self { transport }
    }

    pub fn into_inner(self) -> T {
        self.transport
    }

    fn call(&mut self, opcode: Opcode, payload: &[u8]) -> Result<Vec<u8>, AgentError> {
        let mut req = Vec::with_capacity(2 + payload.len());
        req.push(PROTOCOL_VERSION);
        req.push(opcode as u8);
        req.extend_from_slice(payload);
        let resp = self.transport.exchange(&req)?;
        if resp.is_empty() {
            return Err(AgentError::MalformedReply("empty response"));
        }
        if resp[0] == STATUS_OK {
            Ok(resp[1..].to_vec())
        } else {
            let err = proto_err_from_code(resp[0]);
            let extra = if matches!(err, ProtoError::PinInvalid | ProtoError::PinBlocked) {
                resp.get(1).copied()
            } else {
                None
            };
            Err(AgentError::Device(err, extra))
        }
    }

    fn read_output(&mut self, output_id: u32, total_len: u16, max_chunk: u16) -> Result<Vec<u8>, AgentError> {
        let mut out = Vec::with_capacity(usize::from(total_len));
        let mut offset = 0u16;
        let chunk_cap = max_chunk.min(composite_app::protocol::MAX_HOST_CHUNK_LEN as u16).max(64);
        loop {
            let mut req = [0u8; 8];
            req[0..4].copy_from_slice(&output_id.to_be_bytes());
            req[4..6].copy_from_slice(&offset.to_be_bytes());
            req[6..8].copy_from_slice(&chunk_cap.to_be_bytes());
            let rep = self.call(Opcode::ReadOutput, &req)?;
            if rep.len() < 3 {
                return Err(AgentError::MalformedReply("ReadOutput too short"));
            }
            let remaining = u16::from_be_bytes([rep[0], rep[1]]);
            let chunk = &rep[2..];
            out.extend_from_slice(chunk);
            offset = offset
                .checked_add(u16::try_from(chunk.len()).map_err(|_| AgentError::MalformedReply("chunk len overflow"))?)
                .ok_or(AgentError::MalformedReply("offset overflow"))?;
            if remaining == 0 {
                if out.len() != usize::from(total_len) {
                    return Err(AgentError::MalformedReply("total_len mismatch"));
                }
                return Ok(out);
            }
        }
    }

    pub fn get_info(&mut self) -> Result<DeviceInfo, AgentError> {
        let rep = self.call(Opcode::GetInfo, &[])?;
        if rep.len() != 10 {
            return Err(AgentError::MalformedReply("GetInfo length"));
        }
        Ok(DeviceInfo {
            protocol_version: rep[0],
            max_slots: rep[1],
            p384_backend: if rep[2] == 1 {
                P384BackendKind::Se050
            } else {
                P384BackendKind::Software
            },
            occupied_bitmap: rep[3],
            pin_configured: rep[4] != 0,
            pin_retries: rep[5],
            pin_verified: rep[6] != 0,
            max_chunk: u16::from_be_bytes([rep[7], rep[8]]),
            max_ctx: rep[9],
        })
    }

    pub fn get_slot_info(&mut self, slot: u8) -> Result<SlotInfoReply, AgentError> {
        let rep = self.call(Opcode::GetSlotInfo, &[slot])?;
        if rep.len() != 40 {
            return Err(AgentError::MalformedReply("GetSlotInfo length"));
        }
        Ok(SlotInfoReply {
            occupied: rep[0] != 0,
            alg: rep[1],
            p384_backend: if rep[2] == 1 {
                P384BackendKind::Se050
            } else {
                P384BackendKind::Software
            },
            flags: rep[3],
            sign_counter: u32::from_be_bytes(rep[4..8].try_into().unwrap()),
            pk_sha256: rep[8..40].try_into().unwrap(),
        })
    }

    pub fn generate_key(&mut self, slot: u8, flags: u8) -> Result<GeneratedKey, AgentError> {
        let info = self.get_info()?;
        let rep = self.call(Opcode::GenerateKey, &[slot, flags])?;
        if rep.len() != 39 {
            return Err(AgentError::MalformedReply("GenerateKey length"));
        }
        let output_id = u32::from_be_bytes(rep[0..4].try_into().unwrap());
        let total_len = u16::from_be_bytes(rep[4..6].try_into().unwrap());
        let p384_backend = if rep[6] == 1 {
            P384BackendKind::Se050
        } else {
            P384BackendKind::Software
        };
        let pk_sha256: [u8; 32] = rep[7..39].try_into().unwrap();
        let bytes = self.read_output(output_id, total_len, info.max_chunk)?;
        let raw_pk: [u8; RAW_COMPOSITE_PK_LEN] = bytes
            .try_into()
            .map_err(|_| AgentError::MalformedReply("GenerateKey pk length"))?;
        Ok(GeneratedKey {
            raw_pk,
            pk_sha256,
            p384_backend,
        })
    }

    pub fn get_public_key(&mut self, slot: u8) -> Result<(GeneratedKey, SlotInfoReply), AgentError> {
        let info = self.get_info()?;
        let rep = self.call(Opcode::GetPublicKey, &[slot])?;
        if rep.len() != 44 {
            return Err(AgentError::MalformedReply("GetPublicKey length"));
        }
        let output_id = u32::from_be_bytes(rep[0..4].try_into().unwrap());
        let total_len = u16::from_be_bytes(rep[4..6].try_into().unwrap());
        let flags = rep[6];
        let p384_backend = if rep[7] == 1 {
            P384BackendKind::Se050
        } else {
            P384BackendKind::Software
        };
        let sign_counter = u32::from_be_bytes(rep[8..12].try_into().unwrap());
        let pk_sha256: [u8; 32] = rep[12..44].try_into().unwrap();
        let bytes = self.read_output(output_id, total_len, info.max_chunk)?;
        let raw_pk: [u8; RAW_COMPOSITE_PK_LEN] = bytes
            .try_into()
            .map_err(|_| AgentError::MalformedReply("GetPublicKey pk length"))?;
        Ok((
            GeneratedKey {
                raw_pk,
                pk_sha256,
                p384_backend,
            },
            SlotInfoReply {
                occupied: true,
                alg: trussed_composite::ALG_MLDSA87_P384,
                p384_backend,
                flags,
                sign_counter,
                pk_sha256,
            },
        ))
    }

    pub fn sign_message(
        &mut self,
        slot: u8,
        ctx: &[u8],
        message: &[u8],
    ) -> Result<([u8; RAW_COMPOSITE_SIG_LEN], u32), AgentError> {
        if ctx.len() > trussed_composite::MAX_CTX_LEN || ctx.len() > u8::MAX as usize {
            return Err(AgentError::Device(ProtoError::InvalidParam, None));
        }
        let info = self.get_info()?;
        let chunk_max = usize::from(info.max_chunk)
            .min(composite_app::protocol::MAX_HOST_CHUNK_LEN)
            .max(1);

        let mut init_req = Vec::with_capacity(2 + ctx.len());
        init_req.push(slot);
        init_req.push(ctx.len() as u8);
        init_req.extend_from_slice(ctx);
        let init_rep = self.call(Opcode::SignInit, &init_req)?;
        if init_rep.len() != 4 {
            return Err(AgentError::MalformedReply("SignInit length"));
        }
        let session_id = u32::from_be_bytes(init_rep[0..4].try_into().unwrap());

        if !message.is_empty() {
            for (seq, chunk) in message.chunks(chunk_max).enumerate() {
                let mut up = Vec::with_capacity(8 + chunk.len());
                up.extend_from_slice(&session_id.to_be_bytes());
                up.extend_from_slice(&(seq as u32).to_be_bytes());
                up.extend_from_slice(chunk);
                if let Err(err) = self.call(Opcode::SignUpdate, &up) {
                    let _ = self.abort();
                    return Err(err);
                }
            }
        }

        let fin_rep = match self.call(Opcode::SignFinish, &session_id.to_be_bytes()) {
            Ok(r) => r,
            Err(err) => {
                let _ = self.abort();
                return Err(err);
            }
        };
        if fin_rep.len() != 10 {
            return Err(AgentError::MalformedReply("SignFinish length"));
        }
        let output_id = u32::from_be_bytes(fin_rep[0..4].try_into().unwrap());
        let total_len = u16::from_be_bytes(fin_rep[4..6].try_into().unwrap());
        let counter = u32::from_be_bytes(fin_rep[6..10].try_into().unwrap());

        let sig_bytes = self.read_output(output_id, total_len, info.max_chunk)?;
        let sig: [u8; RAW_COMPOSITE_SIG_LEN] = sig_bytes
            .try_into()
            .map_err(|_| AgentError::MalformedReply("SignFinish sig length"))?;
        Ok((sig, counter))
    }

    pub fn delete_key(&mut self, slot: u8) -> Result<bool, AgentError> {
        let rep = self.call(Opcode::DeleteKey, &[slot])?;
        if rep.len() != 1 {
            return Err(AgentError::MalformedReply("DeleteKey length"));
        }
        Ok(rep[0] != 0)
    }

    pub fn abort(&mut self) -> Result<(), AgentError> {
        let _ = self.call(Opcode::Abort, &[])?;
        Ok(())
    }

    pub fn pin_set(&mut self, pin: &[u8]) -> Result<u8, AgentError> {
        if pin.len() > u8::MAX as usize {
            return Err(AgentError::Device(ProtoError::InvalidParam, None));
        }
        let mut req = Vec::with_capacity(1 + pin.len());
        req.push(pin.len() as u8);
        req.extend_from_slice(pin);
        let rep = self.call(Opcode::PinSet, &req)?;
        zeroize::Zeroize::zeroize(&mut req);
        rep.first()
            .copied()
            .ok_or(AgentError::MalformedReply("PinSet length"))
    }

    pub fn pin_verify(&mut self, pin: &[u8]) -> Result<u8, AgentError> {
        if pin.len() > u8::MAX as usize {
            return Err(AgentError::Device(ProtoError::InvalidParam, None));
        }
        let mut req = Vec::with_capacity(1 + pin.len());
        req.push(pin.len() as u8);
        req.extend_from_slice(pin);
        let rep = self.call(Opcode::PinVerify, &req);
        zeroize::Zeroize::zeroize(&mut req);
        let rep = rep?;
        rep.first()
            .copied()
            .ok_or(AgentError::MalformedReply("PinVerify length"))
    }

    pub fn pin_change(&mut self, old_pin: &[u8], new_pin: &[u8]) -> Result<u8, AgentError> {
        if old_pin.len() > u8::MAX as usize || new_pin.len() > u8::MAX as usize {
            return Err(AgentError::Device(ProtoError::InvalidParam, None));
        }
        let mut req = Vec::with_capacity(2 + old_pin.len() + new_pin.len());
        req.push(old_pin.len() as u8);
        req.extend_from_slice(old_pin);
        req.push(new_pin.len() as u8);
        req.extend_from_slice(new_pin);
        let rep = self.call(Opcode::PinChange, &req);
        zeroize::Zeroize::zeroize(&mut req);
        let rep = rep?;
        rep.first()
            .copied()
            .ok_or(AgentError::MalformedReply("PinChange length"))
    }

    pub fn pin_delete(&mut self, pin: &[u8]) -> Result<(), AgentError> {
        if pin.len() > u8::MAX as usize {
            return Err(AgentError::Device(ProtoError::InvalidParam, None));
        }
        let mut req = Vec::with_capacity(1 + pin.len());
        req.push(pin.len() as u8);
        req.extend_from_slice(pin);
        let rep = self.call(Opcode::PinDelete, &req);
        zeroize::Zeroize::zeroize(&mut req);
        let _ = rep?;
        Ok(())
    }

    pub fn reset_all(&mut self) -> Result<u8, AgentError> {
        let rep = self.call(Opcode::ResetAll, &[])?;
        rep.first()
            .copied()
            .ok_or(AgentError::MalformedReply("ResetAll length"))
    }

    pub fn ensure_pin_verified(&mut self, pin: Option<&str>) -> Result<(), AgentError> {
        let info = self.get_info()?;
        if !info.pin_configured || info.pin_verified {
            return Ok(());
        }
        let Some(p) = pin else {
            return Err(AgentError::Device(ProtoError::PinRequired, None));
        };
        self.pin_verify(p.as_bytes()).map(|_| ())
    }
}
